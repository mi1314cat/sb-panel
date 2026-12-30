#!/usr/bin/env python3
"""SB-Panel 配置分发服务。

把客户端当前的完整配置 (出站 + DNS + 路由) 以 URL 形式提供给局域网里的
其他设备, 让它们导入后直接可用。别人拿到配置后自己连服务器、自己解析
DNS —— 这里只负责把配置发出去, 不做任何转发。

安全:
  - URL 必须带 token, 没有 token 一律 404 (不告诉攻击者路径是否存在)
  - 只监听一个地址, 只发一个文件, 不提供目录浏览, 不读任何其它路径
  - 每次请求都重新合并 conf/ 下的配置片段, 不读预生成的快照 ——
    这样面板里的任何改动下次拉取立刻生效, 不依赖谁记得去刷新快照。
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse as up
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 允许导入的客户端
ADDR = "0.0.0.0"
SUB_PATH = "/sub/"
# /sub/<token>       -> 出站 + DNS + 路由 (不含入站)
# /sub/<token>/tun   -> 同上 + tun 入站 (手机 / Windows 命令行用这个)
# 为什么要 tun 变体: SagerNet 的 openTun() 里直接写着
#   error("android: tun inbound requires VPN service")
# 也就是配置里没有 tun 入站, 它根本不会去启动 Android 的 VpnService。
# 表现是节点和延迟全都正常, 也能点启动不报错, 但状态栏永远没有 VPN 图标,
# 手机流量压根没进代理。所以给手机用必须带 tun。


_CHECK_CACHE = {}


def kernel_check(body, conf_dir):
    """分发前用本机内核 check 一遍将要发出的配置, 结果只做自检头。

    不拦截分发: 本机内核版本可能与手机不一致, check 误报就断供比发一份
    手机自己会报错的配置更糟。但 curl -I 能看到 X-SB-Config-Check,
    坏配置不再静默下发 (selector 悬空/urltest default/duplicate direct
    那几轮都是手机端才炸)。结果按内容哈希缓存, 不每请求跑内核。
    返回 "ok" / "fail" / "unavailable"。
    """
    # android 变体带 override_android_vpn（Android 专属字段），本机
    # Linux 内核 check 必报 unknown field —— 那是平台差异不是配置坏。
    # 自检前剥离该字段验其余部分，否则响应头恒 fail 误导排查；
    # 发出的 body 本身不改，字段由静态断言/真机验。
    try:
        doc = json.loads(body)
        route = doc.get("route") if isinstance(doc, dict) else None
        if isinstance(route, dict) and "override_android_vpn" in route:
            route = dict(route)
            route.pop("override_android_vpn", None)
            doc = dict(doc, route=route)
            body = json.dumps(doc).encode()
    except Exception:
        pass
    digest = hashlib.sha256(body).hexdigest()
    if digest in _CHECK_CACHE:
        return _CHECK_CACHE[digest]
    result = "unavailable"
    cands = [os.environ.get("SB_KERNEL_BIN") or "",
             os.path.join(conf_dir, "..", "core", "sing-box"),
             shutil.which("sing-box") or ""]
    kernel = next((c for c in cands if c and os.access(c, os.X_OK)), "")
    if kernel:
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(
                    "wb", suffix=".json", delete=False) as fh:
                fh.write(body)
                tmp = fh.name
            proc = subprocess.run([kernel, "check", "-c", tmp],
                                  capture_output=True, timeout=10)
            result = "ok" if proc.returncode == 0 else "fail"
            if result == "fail":
                tail = (proc.stderr or proc.stdout or b"").decode(
                    "utf-8", "replace").strip().splitlines()
                sys.stderr.write("分发配置内核 check 失败: %s\n"
                                 % (tail[-1] if tail else "未知"))
        except Exception:
            result = "unavailable"
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    if len(_CHECK_CACHE) > 32:
        _CHECK_CACHE.clear()
    _CHECK_CACHE[digest] = result
    return result


def load_token(path):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return ""


# TUN 入站模板。
#
# 不写 stack —— 省略即默认 system, 这是覆盖面最广的选择:
#   1. mixed 的语义是 "system 的 TCP + gVisor 的 UDP"。也就是说即使 TCP
#      走内核态, **UDP 那一半仍然要 gVisor**。官方 App 和多数第三方内核
#      没有 with_gvisor 构建标签, 发 mixed 过去手机直接起不来, 报
#      "gVisor is not included in this build, rebuild with -tags with_gvisor"。
#   2. stack 这个字段本身在 1.15.0 已废弃, 1.17.0 移除。不写它就不会
#      在新版本上报 deprecated, 语义还正好是想要的 system。
#   3. sing-box check **不验证 gVisor 是否真编进内核**, 要到 start inbound
#      才炸。所以本机(带 gVisor)测永远是绿的, 只有用户手机才暴露。
#      这个坑只能靠"不发可能不兼容的值"来躲, 没法靠测试发现。
def tun_inbound(platform="desktop"):
    """按平台生成 TUN 入站模板。

    desktop 与 android 入站相同, 差别在 route 侧 (见 load_config):
    android 写 override_android_vpn=true (更新前手机实测可用配置;
    2026-12-28 曾误删, 之后直连节点全灭只剩 CDN, 已回退);
    desktop 绝不写 (Android 专属字段)。
    """
    if platform not in ("android", "desktop"):
        raise ValueError("unknown platform: %r" % (platform,))
    return {
        "type": "tun",
        "tag": "tun-in",
        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "mtu": 9000,
        "auto_route": True,
        "strict_route": True,
    }


# 兼容旧引用: 默认即 desktop 模板。
TUN_INBOUND = tun_inbound("desktop")



def _is_foreign_resolver(srv):
    """判断一个 DNS 上游是不是境外解析器。

    走隧道时, 境外解析器返回的地址与代理出口匹配(谷歌等境外站点正常),
    国内解析器返回的是国内线路地址, 与境外出口不匹配。所以境外优先。

    只认明确的境外 DoH 公共解析器, 认不出来就当国内的(保守)。
    """
    host = str(srv.get("server", "")).lower()
    if host in ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
                "9.9.9.9", "149.112.112.112", "208.67.222.222"):
        return True
    name = str(srv.get("tls", {}).get("server_name", "")).lower()
    for dom in ("cloudflare-dns.com", "dns.google", "dns.quad9.net",
                "dns.nextdns.io"):
        if name.endswith(dom):
            return True
    return False


def _merge_fragments(frags):
    """按 sing-box -C 的真实语义合并片段 (CC 1.14.11 实测)。

    内核合并: 数组拼接 (outbounds 跨片段累加, 同 tag 直接 FATAL
    duplicate outbound/endpoint tag), 标量首片段优先 (后片段的
    route.final 被忽略)。旧实现 merged.update() 是后者覆盖, 与内核
    完全相反: 分发/迁移看到的 final 与内核实际用的不是同一个,
    跨片段重复 direct 也看不见。深合并: dict 递归, list 拼接,
    标量保留先出现的值。
    """
    merged = {}

    def merge(dst, src):
        for k, v in src.items():
            if k not in dst:
                dst[k] = json.loads(json.dumps(v))
            elif isinstance(dst[k], dict) and isinstance(v, dict):
                merge(dst[k], v)
            elif isinstance(dst[k], list) and isinstance(v, list):
                dst[k].extend(json.loads(json.dumps(v)))
            # 标量冲突: 首片段优先, 与内核一致

    for frag in frags:
        if isinstance(frag, dict):
            merge(merged, frag)
    return merged


def _dedupe_outbounds(merged):
    """跨片段 outbound/endpoint 同 tag 去重, 保留首个。

    典型场景: 外部导入片段 (90-pcc-*.json) 自带 direct, 聚合片段
    90-outbounds.json 也补了 direct, 内核 -C 拼接后 duplicate tag
    直接 FATAL。outbound 与 endpoint 共用 tag 命名空间, 一并去重。
    返回被删掉的 tag 列表。
    """
    seen, removed = set(), []
    for key in ("outbounds", "endpoints"):
        items = merged.get(key)
        if not isinstance(items, list):
            continue
        keep = []
        for o in items:
            tag = o.get("tag") if isinstance(o, dict) else None
            if tag and tag in seen:
                removed.append(tag)
                continue
            if tag:
                seen.add(tag)
            keep.append(o)
        merged[key] = keep
    dns = merged.get("dns")
    if isinstance(dns, dict) and isinstance(dns.get("servers"), list):
        seen_dns, keep = set(), []
        for s in dns["servers"]:
            tag = s.get("tag") if isinstance(s, dict) else None
            if tag and tag in seen_dns:
                removed.append(tag)
                continue
            if tag:
                seen_dns.add(tag)
            keep.append(s)
        dns["servers"] = keep
    return removed


def _strip_unknown_group_fields(obs):
    """清理组出站未知字段: default 只有 selector 有, urltest 没有。

    sing-box selector 选项含 default (1.14.11 check 实测合法), urltest
    选项只有 outbounds/url/interval/tolerance 等, 带 default 直接
    FATAL 'decode config: outbounds[N].default: unknown field "default"'
    (armbian 1.14.4 菜单 12 实机)。上一轮 _ensure_default_outbound
    对 selector/urltest 一视同仁补 default, 把 AUTO(urltest) 写坏并经
    migrate 持久化进 90-*.json, 本机内核直读即崩。这里对一切非
    selector 出站摘掉 default (含外部导入的 PCC 片段)。
    """
    for o in obs or []:
        if isinstance(o, dict) and o.get("type") != "selector":
            o.pop("default", None)


def _sanitize_outbounds(merged):
    """分发前清理旧格式出站: SSR 删除、旧 WireGuard outbound 转 endpoint。

    conf/ 里可能是旧版面板生成的 90-outbounds.json。把 shadowsocksr /
    旧 wireguard outbound 原样发给新版内核, 对端整份配置 check 失败。
    删除 SSR 时必须同时从 selector/urltest 的成员表里摘掉它的 tag 并
    修 default, 否则引用悬空同样 FATAL。
    """
    obs = merged.get("outbounds") or []
    if not isinstance(obs, list):
        raise ValueError("outbounds is not a list")
    eps = merged.get("endpoints") or []
    if not isinstance(eps, list):
        raise ValueError("endpoints is not a list")
    removed, keep = set(), []
    for o in obs:
        if not isinstance(o, dict):
            raise ValueError("outbound is not a JSON object")
        t = str(o.get("type") or "").lower()
        if t in ("ssr", "shadowsocksr"):
            if o.get("tag"):
                removed.add(o["tag"])
            continue
        if t == "wireguard":
            peer = {"address": o.get("server"), "port": o.get("server_port"),
                    "public_key": o.get("peer_public_key") or o.get("public_key"),
                    "allowed_ips": o.get("allowed_ips") or ["0.0.0.0/0", "::/0"]}
            addr = o.get("local_address") or o.get("address") or []
            if not (o.get("tag") and peer["address"] and peer["port"]
                    and peer["public_key"] and o.get("private_key") and addr):
                if o.get("tag"):
                    removed.add(o["tag"])
                continue
            ep = {"type": "wireguard", "tag": o["tag"], "address": addr,
                  "private_key": o["private_key"], "peers": [peer]}
            if o.get("mtu"):
                ep["mtu"] = o["mtu"]
            eps.append(ep)
            continue
        keep.append(o)
    if removed:
        pruned = []
        for o in keep:
            if o.get("type") in ("selector", "urltest") \
                    and isinstance(o.get("outbounds"), list):
                members = [m for m in o["outbounds"] if m not in removed]
                if not members:
                    continue    # 空组删掉, 不能留悬空引用
                o = dict(o, outbounds=members)
                if o.get("type") == "selector" and (
                        o.get("default") in removed
                        or o.get("default") not in members):
                    if "default" in o:
                        o["default"] = members[0]
            pruned.append(o)
        keep = pruned
    _strip_unknown_group_fields(keep)
    merged["outbounds"] = keep
    if eps:
        merged["endpoints"] = eps
    else:
        merged.pop("endpoints", None)


def _ensure_default_outbound(merged):
    """兜底 route.final 指向的默认出站必须存在。

    实机场景 (armbian, 内核 1.14.4): 旧 conf 的 selector 被订阅导入
    重命名为 PROXY-src_<hash>, route.final 仍是 PROXY, 创建/启动服务
    直接 FATAL "initialize outbound: default outbound not found: PROXY"。
    更新只换脚本不 regen 时 stale 90 片段一直留着, 这一层必须自愈:
      * final 已存在 -> 不动
      * 有 PROXY* / 任一 selector -> final 对齐到它
      * 只有节点 -> 补建 PROXY selector
      * 什么都没有 -> direct
    同时修 selector/urltest 的悬空成员与 default。返回 final tag。
    """
    route = merged.get("route")
    if route is None:
        route = merged["route"] = {}
    if not isinstance(route, dict):
        raise ValueError("route is not a JSON object")
    obs = merged.get("outbounds") or []
    if not isinstance(obs, list):
        raise ValueError("outbounds is not a list")
    eps = merged.get("endpoints") or []
    tags = [o.get("tag") for o in obs if isinstance(o, dict) and o.get("tag")]
    tags += [e.get("tag") for e in eps if isinstance(e, dict) and e.get("tag")]
    tagset = set(tags)
    # 修组内悬空成员/default, 空组删掉 (final 若指它下面会再对齐)
    keep = []
    for o in obs:
        if isinstance(o, dict) and o.get("type") in ("selector", "urltest") \
                and isinstance(o.get("outbounds"), list):
            members = [m for m in o["outbounds"] if m in tagset and m != o.get("tag")]
            if not members:
                continue
            o = dict(o, outbounds=members)
            # default 只有 selector 有; urltest 带 default 内核直接 FATAL
            if o.get("type") == "selector":
                if o.get("default") not in members:
                    o["default"] = members[0]
            else:
                o.pop("default", None)
        keep.append(o)
    merged["outbounds"] = obs = keep
    tags = [o.get("tag") for o in obs if isinstance(o, dict) and o.get("tag")]
    tags += [e.get("tag") for e in eps if isinstance(e, dict) and e.get("tag")]
    tagset = set(tags)
    final = route.get("final")
    if final in tagset:
        # 手机/新设备导入没有本机 Web UI 的 selector 选择状态 (那存在
        # cache 里, 不随配置分发), 只能用 default。default 若是某个
        # 恰好死掉的节点/分组首节点, 明明有可用节点也全灭 (2026-12-28
        # 手机实测: AUTO 测出 ccs-trojan01 494ms, 流量却走死掉的
        # ds-hysteria201)。final selector 里有 urltest 成员时默认选它,
        # 让新设备自动挑可用节点; 用户之后手动切换不受影响。
        types = {o.get("tag"): o.get("type") for o in obs
                 if isinstance(o, dict)}
        for o in obs:
            if isinstance(o, dict) and o.get("tag") == final \
                    and o.get("type") == "selector":
                members = o.get("outbounds") or []
                auto = next((m for m in members
                             if types.get(m) == "urltest"), None)
                if auto:
                    o["default"] = auto
                break
        return final
    selectors = [o["tag"] for o in obs
                 if isinstance(o, dict) and o.get("type") == "selector" and o.get("tag")]
    pick = next((t for t in selectors if t == "PROXY" or t.startswith("PROXY-")), None)
    if pick is None and selectors:
        pick = selectors[0]
    if pick is None:
        real = [o["tag"] for o in obs if isinstance(o, dict) and o.get("tag")
                and o.get("type") not in ("direct", "block", "dns", "selector", "urltest")]
        real += [e["tag"] for e in eps if isinstance(e, dict) and e.get("tag")]
        if real:
            obs.append({"type": "selector", "tag": "PROXY",
                        "outbounds": real, "default": real[0]})
            pick = "PROXY"
        elif "direct" in tagset:
            pick = "direct"
        else:
            obs.append({"type": "direct", "tag": "direct"})
            pick = "direct"
    route["final"] = pick
    # final 悬空对齐/补建后同样强制 default=AUTO(urltest 成员)，
    # 与 final 本就有效分支一致，防新设备落到首成员死节点
    types = {o.get("tag"): o.get("type") for o in obs
             if isinstance(o, dict)}
    for o in obs:
        if isinstance(o, dict) and o.get("tag") == pick \
                and o.get("type") == "selector":
            auto = next((m for m in (o.get("outbounds") or [])
                         if types.get(m) == "urltest"), None)
            if auto:
                o["default"] = auto
            break
    return pick


_BOOTSTRAP_DNS = {"type": "https", "tag": "dns-direct",
                  "server": "223.5.5.5", "server_port": 443,
                  "path": "/dns-query",
                  "tls": {"enabled": True, "server_name": "dns.alidns.com"}}


def _ensure_domain_resolver(merged):
    """兜底 route.default_domain_resolver (sing-box 1.14+ 硬要求)。

    1.12 起缺失只是 deprecated 警告, 1.14.0 起移除: 出站 server 是
    域名 (CDN/Argo 节点) 且配了多个 DNS server 时, 没有
    domain_resolver / route.default_domain_resolver 直接 FATAL
    "initialize outbound[N]: missing domain resolver for domain
    server address" (CBOX 1.14.4 实测报错即此)。新版面板生成的
    conf 自带 resolver, 但家里老版本 conf / DNS_ENABLED=0 /
    resolver 指向已删 tag 时分发出去就是坏配置, 这一层必须兜底,
    与 Share-Service /tun 同语义:
      * 已有且 tag 存在 -> 尊重, 只摘 detour (引导解析不能依赖
        还没建起来的隧道, 否则域名节点鸡生蛋死锁)
      * 没有/悬空 -> 挑 local/hosts 或国内上游保持直连登记;
        都没有 (含完全没有 dns) -> 补 dns-direct 引导上游
    返回 resolver tag。"""
    route = merged.get("route")
    if route is None:
        route = merged["route"] = {}
    if not isinstance(route, dict):
        raise ValueError("route is not a JSON object")
    dns = merged.get("dns")
    if dns is not None and not isinstance(dns, dict):
        raise ValueError("dns is not a JSON object")
    if not isinstance(dns, dict) or not dns.get("servers"):
        merged["dns"] = {"servers": [dict(_BOOTSTRAP_DNS)],
                         "final": "dns-direct"}
        dns = merged["dns"]
    servers = dns["servers"]
    if not isinstance(servers, list) \
            or not all(isinstance(x, dict) for x in servers):
        raise ValueError("dns.servers is not a list of objects")
    ddr = route.get("default_domain_resolver")
    resolver = ddr.get("server") if isinstance(ddr, dict) else ddr
    srv_tags = [x.get("tag") for x in servers]
    if resolver not in srv_tags:
        resolver = None
        for x in servers:
            if x.get("type") in ("local", "hosts") and x.get("tag"):
                resolver = x["tag"]
                break
        if resolver is None:
            for x in servers:
                if x.get("type") in ("https", "quic", "tls", "h3",
                                     "http", "tcp", "udp") \
                        and x.get("tag") \
                        and not _is_foreign_resolver(x):
                    resolver = x["tag"]
                    break
        if resolver is None:
            if "dns-direct" not in srv_tags:
                servers.append(dict(_BOOTSTRAP_DNS))
            resolver = "dns-direct"
    route["default_domain_resolver"] = {"server": resolver}
    for x in servers:
        if x.get("tag") == resolver:
            x.pop("detour", None)  # 引导解析必须直连
    # 出站/endpoint/DNS 上游自带的 domain_resolver 若悬空或为空,
    # route 兜底也救不了 (内核优先看它自己的), 一并修到引导 resolver。
    # 2026-12-28 用户更新后仍报 missing domain resolver 的排查项之一。
    def _fix_dr(obj):
        if not isinstance(obj, dict) or "domain_resolver" not in obj:
            return
        dr = obj["domain_resolver"]
        tag = dr.get("server") if isinstance(dr, dict) else dr
        if tag not in srv_tags:
            obj["domain_resolver"] = {"server": resolver}
    for o in merged.get("outbounds") or []:
        _fix_dr(o)
    for e in merged.get("endpoints") or []:
        _fix_dr(e)
        for p in (e.get("peers") or []) if isinstance(e, dict) else []:
            _fix_dr(p)
    for x in servers:
        _fix_dr(x)
    return resolver


def migrate_confdir(confdir, sub_json=None):
    """启动/更新时迁移旧 conf: 把 resolver 持久化回片段并重写 sub.json。

    分发本身每次请求合并 conf 并兜底 resolver, 但旧机器上 conf 片段
    (90-outbounds.json 的 route) 与快照 sub.json 里一直没有 resolver:
    更新只换文件、regen 未跑时, 本机内核与任何直接读 sub.json 的路径
    仍是坏配置, 用户看到的诊断也一直是 resolver=None, 无从判断修没修。
    这里把兜底结果写回: route 写回最后一个含 route 的片段, dns 写回
    最后一个含 dns 的片段 (没有则并入 route 片段), 出站悬空
    domain_resolver 的修正写回出站片段; sub.json 快照同步重写。
    只写有变化的文件, 原子替换, 首次改动留 .bak-migrate 备份。
    无片段/无出站 (全新安装) 时 no-op 成功。返回 resolver tag 或 None。
    """
    frags = []
    for fn in sorted(os.listdir(confdir)):
        if not fn.endswith(".json"):
            continue
        fp = os.path.join(confdir, fn)
        if not os.path.isfile(fp):
            continue
        with open(fp) as fh:
            frag = json.load(fh)
        if not isinstance(frag, dict):
            raise ValueError("bad config fragment %s" % fn)
        frags.append([fp, frag, json.dumps(frag, sort_keys=True)])
    if not frags:
        return None
    merged = _merge_fragments([frag for _, frag, _ in frags])
    if not merged.get("outbounds"):
        return None
    _dedupe_outbounds(merged)
    _sanitize_outbounds(merged)
    if merged.get("outbounds") and not any(
            o.get("tag") == "direct" for o in merged["outbounds"]):
        merged["outbounds"].insert(0, {"type": "direct", "tag": "direct"})
    _ensure_default_outbound(merged)
    resolver = _ensure_domain_resolver(merged)
    tags = [x.get("tag") for x in merged["dns"]["servers"]]
    if resolver not in tags:
        raise ValueError("resolver %r not in dns servers" % resolver)

    def last_with(key):
        hit = None
        for item in frags:
            if key in item[1]:
                hit = item
        return hit

    route_item = last_with("route") or last_with("outbounds")
    dns_item = last_with("dns") or route_item
    out_item = last_with("outbounds")
    if route_item is not None:
        route_item[1]["route"] = merged["route"]
    if dns_item is not None:
        # dns 同理归一到一个片段, 防 servers 跨片段拼接出重复 tag
        for item in frags:
            if item is not dns_item:
                item[1].pop("dns", None)
        dns_item[1]["dns"] = merged["dns"]
    # route.final 跨片段统一: 内核标量首片段优先, 各片段 final 不一致时
    # 实际生效的是排最前那个, 与分发/面板看到的可能不是同一个。把每个
    # 含 route 的片段的 final/resolver 都写成统一值, 谁先谁后都一样。
    for item in frags:
        r = item[1].get("route")
        if isinstance(r, dict):
            r["final"] = merged["route"].get("final")
            r["default_domain_resolver"] = \
                merged["route"].get("default_domain_resolver")
            if item is not route_item:
                # rules 已合并进 route_item, 这里留着会被内核拼接重复
                r.pop("rules", None)
    if out_item is not None and isinstance(merged.get("outbounds"), list):
        # 出站表跨片段归一: 内核 -C 把各片段 outbounds 拼接, 同 tag
        # (典型 direct) 直接 FATAL duplicate。完整去重后的表只写回
        # 最后一个出站片段, 其余片段摘掉 outbounds/endpoints,
        # 否则本机内核直读 conf 仍拼出重复 tag。
        for item in frags:
            if item is not out_item:
                item[1].pop("outbounds", None)
                item[1].pop("endpoints", None)
        out_item[1]["outbounds"] = merged["outbounds"]
        if merged.get("endpoints"):
            out_item[1]["endpoints"] = merged["endpoints"]
        else:
            out_item[1].pop("endpoints", None)
    for fp, frag, before in frags:
        if json.dumps(frag, sort_keys=True) == before:
            continue
        bak = fp + ".bak-migrate"
        if not os.path.exists(bak):
            with open(fp, "rb") as fh:
                data = fh.read()
            with open(bak, "wb") as fh:
                fh.write(data)
        tmp = fp + ".tmp-migrate"
        with open(tmp, "w") as fh:
            json.dump(frag, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, fp)
    if sub_json is None:
        cand = os.path.join(os.path.dirname(os.path.abspath(confdir)),
                            "share-state", "sub.json")
        sub_json = cand if os.path.exists(cand) else None
    if sub_json:
        snap = {k: v for k, v in merged.items()
                if k not in ("inbounds", "experimental")}
        os.makedirs(os.path.dirname(os.path.abspath(sub_json)),
                    exist_ok=True)
        tmp = sub_json + ".tmp-migrate"
        with open(tmp, "w") as fh:
            json.dump(snap, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, sub_json)
    return resolver



def load_config(confdir, with_tun=False, platform="desktop"):
    """实时合并 conf/ 下的所有片段。

    早先的��现是读一份预生成的快照 (sub.json), 靠 apply_change 钩子刷新。
    问题是 regen_selector (重建 90-outbounds.json) 只在部分操作里跑 ——
    比如菜单 17「应用配置」只重启不重建。于是节点文件已经删了、面板里也
    显示删了, 但聚合配置还是旧的, 快照也跟着是旧的, 别人拉到的还是那个
    已经不存在的节点。

    改成每次请求现场合并: 面板里的操作只要落到了 conf/ 或 nodes/ 里, 下一次
    拉取立刻就是最新的。代价是每个请求读几个 JSON 文件, 局域网这个量级
    完全无所谓。
    """
    if platform not in ("android", "desktop"):
        raise ValueError("unknown platform: %r" % (platform,))
    frags = []
    for fn in sorted(os.listdir(confdir)):
        if not fn.endswith(".json"):
            continue
        fp = os.path.join(confdir, fn)
        if not os.path.isfile(fp):
            continue
        # 坏 JSON 片段绝不静默跳过: 跳过等于发一份残缺配置 (可能少了
        # DNS/路由/出站), 对端拿到后要么起不来要么静默泄露, 而这边还
        # 报 200。宁可整份 503, 让拉取方明确知道配置坏了。
        try:
            with open(fp) as fh:
                frag = json.load(fh)
        except (OSError, ValueError) as e:
            raise ValueError("bad config fragment %s: %s" % (fn, e))
        if not isinstance(frag, dict):
            raise ValueError("bad config fragment %s: not a JSON object" % fn)
        frags.append(frag)
    # 与内核 -C 同语义合并 (数组拼接/标量首片段优先), 再跨片段去重:
    # 外部片段自带 direct + 聚合片段 direct 时, 发出去不能 duplicate。
    merged = _merge_fragments(frags)
    _dedupe_outbounds(merged)
    # 去掉入站: 别的设备用 TUN 还是 SOCKS、监听哪个端口是它自己的事
    merged.pop("inbounds", None)
    # clash_api 的 external_ui 是本机绝对路径, 在别的设备上不存在
    merged.pop("experimental", None)
    if not isinstance(merged.get("outbounds"), list) or not merged["outbounds"]:
        raise ValueError("no outbounds")
    _sanitize_outbounds(merged)
    if not merged.get("outbounds"):
        raise ValueError("no usable outbounds")

    # 兼容 sing-box 1.14.6+: 路由规则里引用的出站必须显式存在。
    # 规则里有 {"ip_is_private": True, "outbound": "direct"}, 而 conf/ 的
    # 90-outbounds.json 可能没有 direct 出站 (旧版 regen_selector 生成的)。
    # 1.14.6 之前不校验或有隐式 direct 兜底, 1.14.6+ 直接 FATAL:
    #   initialize router: rule[N]: outbound not found: direct
    # 已装机的老版本配置也要能发出去, 所以在这一层再兜一次底。
    if not any(o.get("tag") == "direct" for o in merged["outbounds"]):
        merged["outbounds"].insert(0, {"type": "direct", "tag": "direct"})

    _ensure_default_outbound(merged)
    # 1.14+ 域名节点 resolver 兜底 (tun 与非 tun 都要, 见 helper)
    resolver = _ensure_domain_resolver(merged)

    if with_tun:
        merged["inbounds"] = [tun_inbound(platform)]
        route = merged.setdefault("route", {})
        if not isinstance(route, dict):
            raise ValueError("route is not a JSON object")
        if not isinstance(route.setdefault("rules", []), list):
            raise ValueError("route.rules is not a list")
        _fix_rules_for_tun(route["rules"])

        # 防路由回环 + 安卓网卡选择 (回退更新前实测可用配置):
        # auto_detect_interface=true 让出站绑定物理网卡防回灌 TUN;
        # android 必须同时 override_android_vpn=true —— 这是更新前
        # 手机直连节点可用的原配置。2026-12-28 曾以"语义不对"为由
        # 误删该字段并把 IPv6 直连节点移出 AUTO, 结果手机只有 CDN
        # 域名节点能连、直连全 timeout (同网络 Linux 分发机正常,
        # 节点没坏)。用户实测优先于语义推断, 回退原配置, 且不再
        # 排除任何节点: AUTO 保留全部成员靠 urltest 自己挑。
        # 另加官方 fallback 网络策略: 默认网络 (Wi-Fi) 拨不通时
        # 并发试其他网络 (蜂窝/以太网), 救 Wi-Fi IPv6 路由异常时
        # 直连节点被绑死在 wlan0 的情况。desktop 不写安卓字段。
        route["auto_detect_interface"] = True
        if platform == "android":
            route["override_android_vpn"] = True
            # 强制 fallback：旧 conf 残留别的策略也要纠正（定版口径）
            route["default_network_strategy"] = "fallback"
            route.setdefault("default_fallback_network_type",
                             ["cellular", "ethernet", "other"])
        else:
            route.pop("override_android_vpn", None)
            route.pop("default_network_strategy", None)
            route.pop("default_fallback_network_type", None)

        # ---- DNS 上游的可达性: TUN 模式下必须挑直连能通的 -------------
        #
        # 这一轮终于拿到了完整因果链, 每一环都有实测支撑。
        #
        # 用户的启动日志:
        #   network: updated default interface wlan0, index 12, type wifi
        #     -> auto_detect_interface + override_android_vpn 生效, 网卡识别正确
        #   outbound/hysteria2[rn-hysteria201-TLS]: outbound connection to
        #     111.13.40.28:5222
        #     -> 普通出站完全正常
        #   dns: exchange app.market.xiaomi.com. IN A
        #     <--- 之后没有任何日志
        #
        # 于是只剩一个解释: **DNS 上游的地址在本地网络上直连不通**。
        # DNS 模块的 dialer 默认等价于一个空的 direct 出站 —— 它**不走代理**,
        # 是从物理网卡直接出去的。实测(本机, 不经代理):
        #   223.5.5.5  ->  TCP 连通, 0.1s 返回 HTTP/1.1 200 OK
        #   1.1.1.1    ->  TCP 连接超时
        # 而面板生成的 dns.final 指向的正是 **1.1.1.1**(doh-fallback)。
        # 那个可达的 223.5.5.5(doh-main) 只挂在 route.default_domain_resolver
        # 上, 仅用于解析代理节点域名, **普通查询永远轮不到它**。
        #
        # 为什么日志里连报错都没有: TCP 超时是静默等待, sing-box 在超时前
        # 不打日志。所以只有 exchange 一行, 之后什么都没有 —— 与现象吻合。
        #
        # 注意: 我前面测过"经代理访问 1.1.1.1 返回 400", 据此以为它没事。
        # 那是个错误结论 —— 代理路径能通不代表直连路径能通, 而 DNS 走的
        # 恰恰是直连。
        #
        # 修法(最小): TUN 模式下把 dns.final 指向**实测直连可达**的上游。
        # 不改节点、不改协议、不改标签、不改订阅结构。
        # ---- DNS 必须走隧道, 否则既泄露又解析到国内 IP -------------------
        #
        # 用户反馈: 手机上"有些网页能打开, 但 DNS 泄露了, 谷歌搜索不流畅"。
        # 三者是同一个根因。
        #
        # 上一版只把 dns.final 指向了**直连可达**的 223.5.5.5, 那只是让
        # DNS 能出网, 但它是阿里 DNS —— 解析结果按**国内**线路下发, 而且
        # 这个查询本身是**明文可见地发给国内运营商的**(就算加密也仍是国内
        # 解析器)。于是:
        #   * DNS 泄露检测会报出 223.5.5.5
        #   * google.com 解析到国内优化的地址, 但流量又从海外出口出去,
        #     两者不匹配 -> 搜索慢、不稳定
        #
        # 正确做法: 让 DNS 查询本身也走代理隧道, 这样
        #   * 解析器看到的是代理出口 IP, 不会泄露
        #   * 返回的地址按境外线路下发, 和出口匹配 -> 谷歌等恢复正常
        #
        # 实测 detour 是否真的生效(两组对照, 上游都指到直连不通的 9.9.9.9):
        #   无 detour:     dns: lookup failed: dial tcp 9.9.9.9:44...
        #                  (直连, 失败)
        #   detour=PROXY: outbound/anytls[...]: outbound connection to
        #                  9.9.9.9:443
        #                  (DNS 确实进了隧道)
        # 结论: detour 指向 selector 时, DNS 会复用该出站的连接。
        #
        # 注意 detour 不能指向 direct —— 内核会 FATAL:
        #   "detour to an empty direct outbound makes no sense"
        #
        # 上游选谁: 走隧道后不再受"本地能否直连"限制, 所以优先用境外
        # 解析器(1.1.1.1), 它的结果与境外出口匹配; 境外那个不可用时
        # 再退到国内的那个。
        dns = merged.get("dns")
        if dns is not None and not isinstance(dns, dict):
            raise ValueError("dns is not a JSON object")
        if isinstance(dns, dict):
            servers = dns.get("servers", [])
            if not isinstance(servers, list) \
                    or not all(isinstance(x, dict) for x in servers):
                raise ValueError("dns.servers is not a list of objects")
            # 走隧道后, 优先级不再由"本地直连可达性"决定, 而是由
            # "解析结果是否与代理出口匹配"决定 —— 境外解析器优先。
            foreign = [x for x in servers
                       if _is_foreign_resolver(x)]
            domestic = [x for x in servers if x not in foreign]
            ordered = foreign + domestic
            for srv in ordered:
                # detour 只对需要出网的上游有意义; local/hosts 没有 dial 阶段
                # 引导 resolver 保持直连: 它要解析节点域名, 不能依赖隧道
                if srv.get("tag") == resolver:
                    srv.pop("detour", None)
                elif srv.get("type") in ("https", "quic", "tls", "h3",
                                         "http", "tcp", "udp"):
                    srv["detour"] = (merged.get("route") or {}).get("final") or "PROXY"
            # final 优先境外上游, 但不能是引导 resolver (除非只有它)
            for srv in ordered:
                if srv.get("tag") and srv["tag"] != resolver:
                    dns["final"] = srv["tag"]
                    break
            else:
                if ordered:
                    dns["final"] = ordered[0]["tag"]

    return json.dumps(merged, ensure_ascii=False, indent=2).encode("utf-8")


def _fix_rules_for_tun(rules):
    """把 TUN 模式下会坏掉的两条规则挪到正确的位置。

    面板生成的规则顺序是:
        [0] ip_is_private -> direct
        [1] protocol=dns -> hijack-dns
        [2] port=53      -> hijack-dns
    在 mixed 入站下这个顺序没问题(客户端自己解析域名, sing-box 看不到
    DNS 查询)。但在 TUN 模式下会彻底断网:

    TUN 的 DNS 地址是 172.19.0.2(address 里第一个 IPv4 条目的下一个地址,
    官方文档的默认行为), 而 172.19.0.0/12 是私有地址段。于是每一个 DNS
    查询都先命中 [0] ip_is_private -> direct, 被当���"内网流量"直连出去,
    发到 172.19.0.2 —— 而那个地址上什么都没有。

    现象是: VPN 图标正常出来, 但一个网页都打不开, 因为连域名都解析不了。
    更隐蔽的是就算不用 DNS(纯 IP 访问)也可能因为 sniff/分流链断掉而异常。

    所以把 hijack-dns 提到 ip_is_private 前面。dns_mode 默认是 hijack,
    这些规则必须最先命中才有机会接管 DNS。

    顺带说明: 这条规则顺序问题只影响 TUN 变体, 所以放在这里改而不是
    去动面板的 regen_selector —— 面板自己跑在 mixed 入站上, 那个顺序
    对它是对的, 改坏了反而影响本机。
    """
    # sniff 必须在最前面: 否则 TUN 进来的流量只有 IP 没有域名, 分流失准
    if not any(r.get("action") == "sniff" for r in rules):
        rules.insert(0, {"action": "sniff"})

    hijack = [r for r in rules if r.get("action") == "hijack-dns"]
    if not hijack:
        return
    for r in hijack:
        rules.remove(r)

    # 插到 sniff 之后、所有其它规则之前
    pos = 1 if any(r.get("action") == "sniff" for r in rules) else 0
    for r in reversed(hijack):
        rules.insert(pos, r)


class Handler(BaseHTTPRequestHandler):
    server_version = "sb-panel-sub"
    sys_version = ""
    token_path = ""
    conf_dir = ""
    platform = "desktop"

    def log_message(self, fmt, *args):
        # 静默: 这个服务的访问日志没有价值, 反而会刷屏
        pass

    def _deny(self, write_body=True):
        # 用 404 而不是 403: 不泄露"路径存在但没权限"这一信息
        body = b"not found\n"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if write_body:
            self.wfile.write(body)

    def _unavailable(self, write_body=True):
        """配置坏/未生成: 503, 绝不发残缺配置冒充成功。"""
        body = ('{"error":"配置尚未生成或配置片段损坏, 请先在面板里检查"}'
                .encode("utf-8"))
        self.send_response(503)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if write_body:
            self.wfile.write(body)

    def _serve(self, body, write_body=True):
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition",
                         'attachment; filename="sb-client.json"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        # 自检头: curl -I 拉取链接即可确认分发的是新代码且 resolver 在位,
        # 不用把整份配置下载下来翻。旧进程没有这个头 = 服务没重启。
        try:
            _cfg = json.loads(body)
            _ddr = (_cfg.get("route") or {}).get(
                "default_domain_resolver") or {}
            _tag = _ddr.get("server") if isinstance(_ddr, dict) else _ddr
            self.send_header("X-SB-Domain-Resolver", str(_tag or "missing"))
            self.send_header("X-SB-Outbounds",
                             str(len(_cfg.get("outbounds") or [])))
            self.send_header("X-SB-Config-Check",
                             kernel_check(body, self.conf_dir))
        except Exception:
            pass
        self.end_headers()
        if write_body:
            self.wfile.write(body)

    def _expected(self):
        """/sub/<token> —— token 每次重读, 重置后立刻生效, 不用重启服务"""
        return SUB_PATH + load_token(self.token_path)

    def _authorized(self, path):
        """只认 /sub/<token> 和 /sub/<token>/tun 两种路径。"""
        tok = load_token(self.token_path)
        if not tok:
            return False          # token 还没生成, 不能让 /sub/ 裸奔
        exp = SUB_PATH + tok
        return path in (exp, exp + "/tun")

    def _request_platform(self):
        """平台: 默认取启动参数 --platform, 单次请求可用 ?platform= 覆盖。

        覆盖是为了同一分发服务同时给手机和桌面发 TUN 配置; 不带参数时
        严格按 --platform; android 写 override_android_vpn, desktop 不写。
        非法平台值返回 None, 调用方按 503 处理, 不猜。
        """
        qs = up.parse_qs(up.urlsplit(self.path).query)
        vals = qs.get("platform")
        if not vals:
            return self.platform
        return vals[0] if vals[0] in ("android", "desktop") else None

    def _handle(self, write_body):
        path = self.path.split("?", 1)[0]
        if not self._authorized(path):
            self._deny(write_body)
            return
        platform = self._request_platform()
        if platform is None:
            self._unavailable(write_body)
            return
        try:
            body = load_config(self.conf_dir, path.endswith("/tun"),
                               platform=platform)
        except Exception:
            # 坏 JSON 片段 / 结构损坏 / 目录不可读: 一律 503。
            # 以前 do_HEAD 这里没有异常处理, load_config 一抛就断开
            # 连接, 客户端只看到空响应, 根本不知道是配置坏了。
            self._unavailable(write_body)
            return
        self._serve(body, write_body)

    def do_GET(self):
        self._handle(write_body=True)

    def do_HEAD(self):
        self._handle(write_body=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9293)
    ap.add_argument("--token-file", required=False, default="")
    ap.add_argument("--config-dir", required=True)
    ap.add_argument("--platform", choices=("android", "desktop"),
                    default="desktop",
                    help="TUN 模板平台 (默认 desktop 不写 override_android_vpn, "
                         "android 写 true)")
    ap.add_argument("--migrate", action="store_true",
                    help="只迁移旧 conf/sub.json 补 resolver 后退出")
    ap.add_argument("--sub-json", default=None,
                    help="迁移时同步重写的 sub.json 快照路径")
    args = ap.parse_args()
    if args.migrate:
        try:
            tag = migrate_confdir(args.config_dir, args.sub_json)
        except Exception as e:
            sys.stderr.write("迁移失败: %s\n" % e)
            return 1
        sys.stderr.write("迁移完成: default_domain_resolver=%s\n"
                         % (tag or "无配置, 跳过"))
        return 0
    if not args.token_file:
        sys.stderr.write("--token-file 必填\n")
        return 2
    # 启动即迁移: 只重启服务 (没跑更新/regen) 的旧机器也要自愈
    try:
        tag = migrate_confdir(args.config_dir, args.sub_json)
        if tag:
            sys.stderr.write("启动迁移: default_domain_resolver=%s\n" % tag)
    except Exception as e:
        sys.stderr.write("启动迁移失败 (继续启动, 拉取时仍兜底): %s\n" % e)

    Handler.token_path = args.token_file
    Handler.conf_dir = args.config_dir
    Handler.platform = args.platform

    # 每次请求都重读 token, 不缓存 —— 面板里重置 token 后立刻生效,
    # 不需要重启这个服务。
    if not load_token(args.token_file):
        sys.stderr.write("token 文件为空: %s\n" % args.token_file)
        return 1
    if not os.path.isdir(args.config_dir):
        sys.stderr.write("配置目录不存在: %s\n" % args.config_dir)
        return 1

    srv = ThreadingHTTPServer((ADDR, args.port), Handler)
    srv.daemon_threads = True
    sys.stderr.write("配置分发服务已监听 %s:%d\n" % (ADDR, args.port))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())