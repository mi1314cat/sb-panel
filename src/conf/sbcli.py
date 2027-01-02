#!/usr/bin/env python3
"""sbcli — sing-box 服务端正式非交互 CLI（Python 3 标准库）。

用法示例（全局选项必须在子命令之前）:
    sbcli.py --json status
    sbcli.py --json node add reality --port 443 --server 1.2.3.4 --domain www.microsoft.com
    sbcli.py --json --yes batch add --recommended --port-start 20000 --server 1.2.3.4
    sbcli.py node del reality01 --yes
    sbcli.py --json share create-all --max-uses 1 --ttl-hours 24
    sbcli.py --json share list
    sbcli.py --json node set-endpoint --name v1 --server tunnel.example.com --port 443

退出码: 0 成功 / 1 运行失败 / 2 用法错误 / 3 校验或冲突 /
        4 不存在 / 5 批量部分成功。
--json 时 stdout 只输出 {"ok","code","data","error"}，日志一律走 stderr。

环境变量:
    SB_ROOT       默认 /root/catmi/sing-box
    SB_CONFIG_DIR 默认 $SB_ROOT/config
    SB_OUT_DIR    默认 $SB_ROOT/out
    SB_BACKUP_DIR 默认 $SB_ROOT/backup
    SB_BIN        默认 $SB_ROOT/sing-box
    SB_SERVICE    默认 sing-box
    SB_SYSTEMD_UNIT_DIR  默认 /etc/systemd/system（uninstall 删 unit 用）
    SB_GITHUB_API_BASE   默认 https://api.github.com（kernel 下载用）
    SB_SHARE_BASE_URL / SB_SHARE_ADMIN_TOKEN / SB_SHARE_ADMIN_TOKEN_FILE /
    SB_SHARE_ETC / SB_SHARE_PORT_FILE
                         公共分享服务定位覆盖（uninstall 吊销分享用；
                         缺省按 /etc/proxy-share-service + /run 实际端口发现）
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import uuid as uuid_mod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_CONFLICT, EXIT_NOT_FOUND, EXIT_PARTIAL = 0, 1, 2, 3, 4, 5

# 协议元数据: exposure=暴露面(public 直连公开端口/cdn 可走 CDN/udp 需 UDP/compat 兼容型)
# risk=low|medium|high（封锁/兼容风险粗分）, recommended=批量默认推荐集
PROTOCOLS = {
    "reality":     {"exposure": "public", "risk": "low",    "recommended": True,  "tls": "reality",
                    "desc": "VLESS + REALITY，借真实站点握手，无需自有证书"},
    "vless":       {"exposure": "cdn",    "risk": "medium", "recommended": False, "tls": "tls",
                    "desc": "VLESS + TLS，可配 ws/grpc/http/httpupgrade 传输走 CDN"},
    "vmess":       {"exposure": "cdn",    "risk": "high",   "recommended": False, "tls": "tls",
                    "desc": "VMess + TLS，兼容老客户端，特征较明显"},
    "trojan":      {"exposure": "cdn",    "risk": "medium", "recommended": False, "tls": "tls",
                    "desc": "Trojan + TLS，可配传输走 CDN"},
    "shadowsocks": {"exposure": "compat", "risk": "low",    "recommended": True,  "tls": "none",
                    "desc": "Shadowsocks 2022，兼容面最广，无 TLS"},
    "tuic":        {"exposure": "udp",    "risk": "medium", "recommended": False, "tls": "tls",
                    "desc": "TUIC v5，QUIC/UDP，需放行 UDP"},
    "hysteria2":   {"exposure": "udp",    "risk": "low",    "recommended": True,  "tls": "tls",
                    "desc": "Hysteria2，QUIC/UDP，弱网表现好，支持 masquerade/obfs"},
    "anytls":      {"exposure": "public", "risk": "low",    "recommended": True,  "tls": "tls",
                    "desc": "AnyTLS，TLS 伪装好，TCP 直连"},
    "naive":       {"exposure": "compat", "risk": "medium", "recommended": False, "tls": "tls",
                    "desc": "NaiveProxy，客户端需 Cronet(libcronet.so) 构建"},
    "shadowtls":   {"exposure": "public", "risk": "medium", "recommended": False, "tls": "shadowtls",
                    "desc": "ShadowTLS v3 + 内层 Shadowsocks 2022 双 inbound"},
    "snell":       {"exposure": "compat", "risk": "medium", "recommended": False, "tls": "none",
                    "desc": "Snell 原生 inbound，服务端 v5(客户端 v4)/v6"},
}
RECOMMENDED = ["reality", "hysteria2", "anytls", "shadowsocks"]  # 批量默认推荐集（顺序即生成顺序）
TRANSPORT_PROTOS = {"reality", "vless", "vmess", "trojan"}
TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class CliError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


@dataclass
class Result:
    code: int = EXIT_OK
    data: object = None
    text: str = ""


@dataclass
class Env:
    root: Path
    config_dir: Path
    out_dir: Path
    backup_dir: Path
    bin: Path
    service: str
    unit_dir: Path = field(default_factory=lambda: Path("/etc/systemd/system"))

    @classmethod
    def from_os(cls):
        root = Path(os.environ.get("SB_ROOT") or "/root/catmi/sing-box")
        return cls(
            root=root,
            config_dir=Path(os.environ.get("SB_CONFIG_DIR") or root / "config"),
            out_dir=Path(os.environ.get("SB_OUT_DIR") or root / "out"),
            backup_dir=Path(os.environ.get("SB_BACKUP_DIR") or root / "backup"),
            bin=Path(os.environ.get("SB_BIN") or root / "sing-box"),
            service=os.environ.get("SB_SERVICE") or "sing-box",
            unit_dir=Path(os.environ.get("SB_SYSTEMD_UNIT_DIR") or "/etc/systemd/system"),
        )

    def ensure_dirs(self):
        for d in (self.root, self.config_dir, self.out_dir, self.backup_dir):
            d.mkdir(parents=True, exist_ok=True)




def detect_public_ipv4() -> str:
    """探测本机公网 IPv4（网卡 global 地址优先，其次出口探测）。
    推荐配置给用户无脑用：没给 --server 时绝不能把 127.0.0.1 写进
    客户端产物——用户拿到分享链接在别的机器上永远连不上。"""
    import ipaddress
    import subprocess
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"],
                             capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                ip = parts[3].split("/")[0]
                try:
                    if ipaddress.ip_address(ip).is_global:
                        return ip
                except ValueError:
                    pass
    except Exception:  # noqa: BLE001
        pass
    try:
        import urllib.request
        with urllib.request.urlopen("https://api.ipify.org", timeout=6) as r:
            ip = r.read().decode().strip()
        if ipaddress.ip_address(ip).is_global:
            return ip
    except Exception:  # noqa: BLE001
        pass
    # 无公网 IPv4 时退到公网 IPv6（监听 :: 双栈，产物写 IPv6 也能连）
    try:
        out = subprocess.run(["ip", "-6", "-o", "addr", "show", "scope", "global"],
                             capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                ip = parts[3].split("/")[0]
                try:
                    a = ipaddress.ip_address(ip)
                    if a.is_global and not a.is_private:
                        return ip
                except ValueError:
                    pass
    except Exception:  # noqa: BLE001
        pass
    return ""


def log(*args):
    print(*args, file=sys.stderr, flush=True)


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def run(cmd, timeout=60, env=None):
    try:
        return subprocess.run([str(c) for c in cmd], capture_output=True, text=True,
                              timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


def write_json(path: Path, obj, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp{os.getpid()}")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- service
def service_state(env: Env):
    """返回 (state, detail)。state: active|inactive|failed|...|unavailable(无 systemd)。"""
    exe = shutil.which("systemctl")
    if not exe:
        return "unavailable", "systemctl 不存在（无 systemd）"
    p = run([exe, "is-active", env.service], timeout=15)
    state = (p.stdout or "").strip().splitlines()[0] if (p.stdout or "").strip() else ""
    err = (p.stderr or "").strip()
    if not state or "not been booted with systemd" in err or "Failed to connect" in err:
        return "unavailable", err or "systemd 不可用"
    return state, err


def service_active(env: Env):
    return service_state(env)[0] == "active"


def systemctl(env: Env, action, timeout=60):
    exe = shutil.which("systemctl")
    if not exe:
        raise CliError(EXIT_FAIL, "无 systemd（systemctl 不存在），无法执行 service 操作")
    return run([exe, action, env.service], timeout=timeout)


def wait_active(env: Env, want_active=True, tries=25):
    for _ in range(tries):
        active = service_active(env)
        if active == want_active:
            return True
        time.sleep(0.2)
    return service_active(env) == want_active


def restart_and_verify(env: Env):
    p = systemctl(env, "restart")
    if p.returncode != 0 or not wait_active(env, True):
        state, detail = service_state(env)
        raise CliError(EXIT_FAIL,
                       f"服务 {env.service} 重启后未 active（state={state}）"
                       + (f": {detail or (p.stderr or '').strip()}" if (detail or p.stderr) else ""))


# ---------------------------------------------------------------- config scan / check
def scan_config(env: Env):
    """扫描 config/*.json，返回 (nodes, endpoints, files)。nodes 每项含 file/inbound。"""
    nodes, endpoints, files = [], [], []
    if env.config_dir.is_dir():
        for f in sorted(env.config_dir.glob("*.json")):
            files.append(f)
            try:
                doc = read_json(f)
            except Exception as e:  # 坏 JSON 不让 list 整体崩，标记出来
                nodes.append({"tag": None, "type": None, "proto": None, "file": str(f),
                              "error": f"JSON 解析失败: {e}"})
                continue
            for ib in doc.get("inbounds") or []:
                if isinstance(ib, dict):
                    nodes.append({"tag": ib.get("tag"), "type": ib.get("type"),
                                  "proto": guess_proto(ib), "listen": ib.get("listen"),
                                  "listen_port": ib.get("listen_port"),
                                  "file": str(f), "inbound": ib})
            for ep in doc.get("endpoints") or []:
                if isinstance(ep, dict):
                    endpoints.append({"tag": ep.get("tag"), "type": ep.get("type"),
                                      "file": str(f), "endpoint": ep})
    return nodes, endpoints, files


def guess_proto(ib):
    t = ib.get("type")
    if t == "vless" and ((ib.get("tls") or {}).get("reality") or {}).get("enabled"):
        return "reality"
    return t


def used_tags_ports(env: Env):
    nodes, endpoints, _ = scan_config(env)
    tags = {n["tag"] for n in nodes + endpoints if n.get("tag")}
    ports = {n["listen_port"] for n in nodes if isinstance(n.get("listen_port"), int)}
    return tags, ports


def check_config(env: Env):
    """bin 存在时跑 `SB_BIN check -C config`。返回 (ok, output, skipped)。"""
    if not (env.bin.is_file() and os.access(env.bin, os.X_OK)):
        log(f"警告: SB_BIN 不存在或不可执行（{env.bin}），跳过 sing-box check")
        return True, "", True
    env.config_dir.mkdir(parents=True, exist_ok=True)
    if not any(env.config_dir.glob("*.json")):
        # 全新安装尚无配置：空目录 check 会 EOF 失败，属无配置而非配置非法
        log("警告: config 目录为空，跳过 sing-box check")
        return True, "", True
    p = run([env.bin, "check", "-C", env.config_dir], timeout=60)
    out = ((p.stdout or "") + (p.stderr or "")).strip()
    return p.returncode == 0, out, False


# ---------------------------------------------------------------- transaction
class Snapshot:
    """快照 config 目录 + 若干额外文件（out/meta/证书），失败时全回滚。"""

    def __init__(self, env: Env, extra_paths=()):
        self.env = env
        self.tmp = Path(tempfile.mkdtemp(prefix="sbcli-snap-"))
        self.config_existed = env.config_dir.is_dir()
        if self.config_existed:
            shutil.copytree(env.config_dir, self.tmp / "config")
        self.extra = {}
        for i, p in enumerate(extra_paths):
            p = Path(p)
            if p.is_file():
                saved = self.tmp / f"extra-{i}"
                shutil.copy2(p, saved)
                self.extra[p] = saved
            else:
                self.extra[p] = None

    def restore(self):
        env = self.env
        if env.config_dir.is_dir():
            shutil.rmtree(env.config_dir)
        if self.config_existed:
            shutil.copytree(self.tmp / "config", env.config_dir)
        else:
            env.config_dir.mkdir(parents=True, exist_ok=True)
        for p, saved in self.extra.items():
            if saved is None:
                p.unlink(missing_ok=True)
            else:
                p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(saved, p)

    def discard(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def transact(env: Env, write_fn, extra_paths=(), no_restart=False):
    """快照 → write_fn() → check → 服务原本 active 则 restart 验活 → 失败全回滚。"""
    env.ensure_dirs()
    snap = Snapshot(env, extra_paths)
    was_active = service_active(env)
    try:
        result = write_fn()
        ok, out, _skipped = check_config(env)
        if not ok:
            raise CliError(EXIT_FAIL, f"sing-box check 失败，已回滚: {out[-2000:]}")
        restarted = False
        if was_active and not no_restart:
            restart_and_verify(env)
            restarted = True
        elif was_active and no_restart:
            log("警告: --no-restart，服务未重启，新配置尚未生效")
        snap.discard()
        return result, {"was_active": was_active, "restarted": restarted}
    except BaseException:
        snap.restore()
        snap.discard()
        if was_active and not no_restart:
            # 回滚后尽力把服务拉回旧配置
            try:
                systemctl(env, "restart")
                wait_active(env, True, tries=10)
            except Exception as e:
                log(f"警告: 回滚后重启服务失败: {e}")
        raise


# ---------------------------------------------------------------- status / service
def kernel_version(env: Env):
    if env.bin.is_file() and os.access(env.bin, os.X_OK):
        p = run([env.bin, "version"], timeout=15)
        line = ((p.stdout or "") + (p.stderr or "")).strip().splitlines()
        if line:
            m = re.search(r"(\d+\.\d+\.\d+[^\s]*)", line[0])
            return (m.group(1) if m else line[0]), line[0]
    return None, None


def status_data(env: Env):
    state, detail = service_state(env)
    nodes, endpoints, files = scan_config(env)
    version, version_line = kernel_version(env)
    return {
        "root": str(env.root), "config_dir": str(env.config_dir),
        "out_dir": str(env.out_dir), "backup_dir": str(env.backup_dir),
        "bin": str(env.bin), "bin_exists": env.bin.is_file(),
        "version": version, "version_line": version_line,
        "libcronet": str(env.bin.parent / "libcronet.so"),
        "libcronet_exists": (env.bin.parent / "libcronet.so").is_file(),
        "service": env.service, "service_state": state, "service_detail": detail,
        "systemd_available": state != "unavailable",
        "node_count": len([n for n in nodes if n.get("tag")]),
        "endpoint_count": len(endpoints), "config_files": len(files),
    }


def cmd_status(env, args):
    data = status_data(env)
    text = (f"service={data['service']} state={data['service_state']} "
            f"version={data['version']} nodes={data['node_count']} "
            f"endpoints={data['endpoint_count']} root={data['root']}")
    if data["service_state"] != "active":
        raise CliError(EXIT_FAIL, f"服务未运行（state={data['service_state']}）"
                       + (f": {data['service_detail']}" if data["service_detail"] else ""), data)
    return Result(EXIT_OK, data, text)


def cmd_service(env, args):
    action = args.action
    if action == "status":
        return cmd_status(env, args)
    state, detail = service_state(env)
    if state == "unavailable":
        raise CliError(EXIT_FAIL, f"无 systemd，无法 {action} 服务: {detail}", status_data(env))
    if action in ("start", "restart"):
        env.ensure_dirs()
    p = systemctl(env, action)
    if action in ("start", "restart"):
        if p.returncode != 0 or not wait_active(env, True):
            raise CliError(EXIT_FAIL, f"service {action} 后未 active: {(p.stderr or '').strip()}",
                           status_data(env))
    elif action == "stop":
        if p.returncode != 0 or not wait_active(env, False):
            raise CliError(EXIT_FAIL, f"service stop 后仍 active: {(p.stderr or '').strip()}",
                           status_data(env))
    data = status_data(env)
    return Result(EXIT_OK, data, f"service {action} ok, state={data['service_state']}")


# ---------------------------------------------------------------- node list/show/del
def public_node(n):
    return {k: n.get(k) for k in ("tag", "type", "proto", "listen", "listen_port", "file", "error")
            if n.get(k) is not None}


def cmd_node_list(env, args):
    nodes, endpoints, _ = scan_config(env)
    data = {"nodes": [public_node(n) for n in nodes],
            "endpoints": [{"tag": e["tag"], "type": e["type"], "file": e["file"]} for e in endpoints],
            "count": len([n for n in nodes if n.get("tag")])}
    lines = [f"{n.get('tag')}\t{n.get('proto') or n.get('type')}\t{n.get('listen')}:{n.get('listen_port')}\t{n.get('file')}"
             for n in nodes] or ["(无节点)"]
    return Result(EXIT_OK, data, "\n".join(lines))


def find_node(env, tag):
    nodes, _, _ = scan_config(env)
    for n in nodes:
        if n.get("tag") == tag:
            return n
    return None


def cmd_node_show(env, args):
    n = find_node(env, args.tag)
    if not n:
        raise CliError(EXIT_NOT_FOUND, f"节点不存在: {args.tag}")
    meta_path = env.out_dir / f"sb_meta-{args.tag}.json"
    client_path = env.out_dir / f"sb_client-{args.tag}.json"
    meta = None
    if meta_path.is_file():
        try:
            meta = read_json(meta_path)
        except Exception:
            meta = None
    data = {**public_node(n), "inbound": n.get("inbound"), "meta": meta,
            "client_file": str(client_path) if client_path.is_file() else None,
            "meta_file": str(meta_path) if meta_path.is_file() else None}
    return Result(EXIT_OK, data, json.dumps(data, ensure_ascii=False, indent=2))


def _share_refresh(env, revoke_tag=None):
    """节点增删后收口分享：先吊销被删 tag 的单节点分享，再 regen-aggregate
    重建聚合产物并刷新已发 all 分享内容（token 不变）。

    刷新失败不回滚节点操作，但如实上报 share_refresh，绝不假成功。
    SB_SHARE_REFRESH=0 时跳过（隔离测试/批量中间态）。
    """
    if os.environ.get("SB_SHARE_REFRESH", "1") == "0":
        return {"status": "skipped"}
    try:
        script = _share_script(env, "share.sh", "SB_SHARE_SH")
    except CliError as e:
        return {"status": "failed", "error": e.message}
    steps = []
    if revoke_tag:
        steps.append(["revoke-tag", revoke_tag])
    steps.append(["regen-aggregate"])
    for step in steps:
        try:
            p = subprocess.run(["bash", str(script), *step],
                               capture_output=True, text=True, timeout=120,
                               env=_share_env(env))
        except Exception as e:  # noqa: BLE001
            return {"status": "failed", "step": step[0], "error": str(e)}
        if p.returncode != 0:
            return {"status": "failed", "step": step[0],
                    "exit_code": p.returncode,
                    "error": _clean_stderr(p.stderr)}
    return {"status": "ok"}


def cmd_node_del(env, args):
    if not (getattr(args, "yes", False)):
        raise CliError(EXIT_USAGE, "node del 是破坏性操作，必须加 --yes（全局或子命令后）")
    n = find_node(env, args.tag)
    if not n:
        raise CliError(EXIT_NOT_FOUND, f"节点不存在: {args.tag}")
    cfg_file = Path(n["file"])
    client = env.out_dir / f"sb_client-{args.tag}.json"
    meta = env.out_dir / f"sb_meta-{args.tag}.json"
    endpoint = env.out_dir / f"sb_endpoint-{args.tag}.json"
    share_tag = env.out_dir / f"share_tag-{args.tag}.txt"

    def do_delete():
        # 同文件可能含内层 inbound（如 shadowtls），整文件即该节点，整体删除
        cfg_file.unlink(missing_ok=True)
        client.unlink(missing_ok=True)
        meta.unlink(missing_ok=True)
        endpoint.unlink(missing_ok=True)
        share_tag.unlink(missing_ok=True)
        warp_prune_deleted_node(env, args.tag)
        return {"deleted": args.tag, "config_file": str(cfg_file)}

    data, svc = transact(env, do_delete,
                         extra_paths=[client, meta, endpoint, share_tag],
                         no_restart=getattr(args, "no_restart", False))
    data.update(svc)
    # 收口：吊销该 tag 单节点分享 + 刷新 all 分享，否则已发链接继续发死节点
    data["share_refresh"] = _share_refresh(env, revoke_tag=args.tag)
    return Result(EXIT_OK, data, f"已删除节点 {args.tag}（{cfg_file}）")


# ---------------------------------------------------------------- set-endpoint / capabilities
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
# Argo/Cloudflare 隧道只转发 HTTP 系传输；Reality/UDP/裸 TCP 明确拒绝，不假成功。
_TUNNEL_PROTOS = {"vless", "vmess", "trojan"}
_TUNNEL_TRANSPORTS = {"ws", "grpc", "http", "httpupgrade"}


def _valid_domain(value):
    return bool(value) and bool(_DOMAIN_RE.match(value.strip().lower()))


def cmd_capabilities(env, args):
    cmds = {
        "status": {"supported": True},
        "service.status": {"supported": True},
        "service.start": {"supported": True},
        "service.stop": {"supported": True},
        "service.restart": {"supported": True},
        "node.list": {"supported": True},
        "node.show": {"supported": True},
        "node.add": {"supported": True},
        "node.del": {"supported": True},
        "batch.list": {"supported": True},
        "batch.add": {"supported": True},
        "kernel.status": {"supported": True},
        "config.check": {"supported": True},
        "config.backup": {"supported": True},
        "endpoint.list": {"supported": True},
        "share.create": {"supported": True,
                         "note": "包 conf/share.sh create/create-all，JSON 信封输出"},
        "share.list": {"supported": True,
                       "note": "包 conf/share_client.py list（provider=sing-box）"},
        "share.revoke": {"supported": True,
                         "note": "按 tag 吊销分享（幂等，无记录也成功）"},
        "feeder.ensure": {"supported": True, "note": "转化器托管：确保 sing-box 二进制可用"},
        "feeder.run": {"supported": True, "note": "以调用方配置起独立 feeder 进程/单元，起前强制 check"},
        "feeder.status": {"supported": True},
        "feeder.stop": {"supported": True},
        "feeder.restart": {"supported": True},
        "feeder.check": {"supported": True, "note": "只校验调用方 feeder 配置（字段维护归 SB 项目）"},
        "warp.status": {"supported": True, "note": "warp-core 可选增强检测/标记/域名/fail-open watchdog"},
        "warp.mark": {"supported": True},
        "warp.domain": {"supported": True},
        "warp.landing-failover": {"supported": False,
            "note": "sing-box 无可靠落地优先级回退，明确报错不假成功"},
        "server.node.set-endpoint": {
            "supported": True,
            "note": "只改客户端产物/meta 的 server/sni/port（Argo 隧道域名），"
                    "不改服务端 inbound 监听；仅 vless/vmess/trojan + "
                    "ws/grpc/http/httpupgrade，其余明确报 unsupported"},
    }
    return Result(EXIT_OK, {"project": "sing-box", "commands": cmds},
                  json.dumps(cmds, ensure_ascii=False, indent=2))


def _endpoint_rewrite_outbound(ob, server, sni, port, follow):
    ob["server"] = server
    ob["server_port"] = port
    tls = ob.get("tls")
    if isinstance(tls, dict) and tls.get("enabled", True):
        tls["server_name"] = sni
    tr = ob.get("transport")
    if isinstance(tr, dict):
        headers = tr.get("headers")
        if isinstance(headers, dict) and headers.get("Host") in follow:
            headers["Host"] = sni
        if tr.get("host") in follow:
            tr["host"] = sni
        if isinstance(tr.get("host"), list):
            tr["host"] = [sni if h in follow else h for h in tr["host"]]


def cmd_node_set_endpoint(env, args):
    """把节点客户端可见端点改到隧道域名（Argo attach 契约的 SB 原生实现）。

    只改 out/sb_client-<tag>.json（及聚合 all 中同 tag outbound）、
    sb_meta-<tag>.json（存在时）与 sb_endpoint-<tag>.json 标记；
    服务端 inbound 的 listen/listen_port/证书一律不动，因此不重启服务。
    分享一致性校验凭 endpoint 标记放行隧道端口（见 share.sh）。
    """
    tag = getattr(args, "name", None) or getattr(args, "tag", None)
    if not tag or not TAG_RE.match(tag):
        raise CliError(EXIT_USAGE, "set-endpoint 需要 --name <tag>")
    server = (getattr(args, "server", None) or "").strip().lower()
    sni = (getattr(args, "sni", None) or server).strip().lower()
    port = int(getattr(args, "port", None) or 443)
    if not _valid_domain(server):
        raise CliError(EXIT_USAGE,
                       f"--server 必须是域名形态（无 scheme/路径/端口，非 IP）: {server}")
    if not _valid_domain(sni):
        raise CliError(EXIT_USAGE, f"--sni 必须是域名形态: {sni}")
    if not (1 <= port <= 65535):
        raise CliError(EXIT_USAGE, f"非法端口: {port}")
    n = find_node(env, tag)
    if not n:
        raise CliError(EXIT_NOT_FOUND, f"节点不存在: {tag}")
    proto = n.get("proto") or n.get("type")
    transport = ((n.get("inbound") or {}).get("transport") or {}).get("type")
    if proto not in _TUNNEL_PROTOS or transport not in _TUNNEL_TRANSPORTS:
        raise CliError(
            EXIT_CONFLICT,
            f"节点 {tag}（{proto}+{transport or 'tcp'}）不能进 Argo 隧道："
            "隧道只转发 vless/vmess/trojan 的 ws/grpc/http/httpupgrade，"
            "Reality/UDP/裸 TCP 请走直连",
            {"unsupported": True, "tag": tag, "proto": proto,
             "transport": transport})
    client_file = env.out_dir / f"sb_client-{tag}.json"
    if not client_file.is_file():
        raise CliError(EXIT_NOT_FOUND,
                       f"客户端产物不存在，无法改端点: {client_file}")
    all_file = env.out_dir / "sb_client-all.json"
    meta_file = env.out_dir / f"sb_meta-{tag}.json"
    marker_file = env.out_dir / f"sb_endpoint-{tag}.json"
    docs = {}
    for f in (client_file, all_file, meta_file):
        if f.is_file():
            try:
                docs[f] = read_json(f)
            except Exception as e:
                raise CliError(EXIT_FAIL, f"产物 JSON 解析失败 {f}: {e}")
    client_obs = [o for o in (docs[client_file].get("outbounds") or [])
                  if isinstance(o, dict) and o.get("tag") == tag]
    if not client_obs:
        raise CliError(EXIT_FAIL,
                       f"客户端产物里没有 tag={tag} 的 outbound: {client_file}")
    prev = {"server": client_obs[0].get("server"),
            "port": client_obs[0].get("server_port"),
            "sni": ((client_obs[0].get("tls") or {}).get("server_name"))}
    follow = {v for v in (prev["server"], prev["sni"]) if v}
    for ob in client_obs:
        _endpoint_rewrite_outbound(ob, server, sni, port, follow)
    changed = [client_file]
    if all_file in docs:
        hit = False
        for ob in docs[all_file].get("outbounds") or []:
            if isinstance(ob, dict) and ob.get("tag") == tag:
                _endpoint_rewrite_outbound(ob, server, sni, port, follow)
                hit = True
        if hit:
            changed.append(all_file)
    endpoint = {"tag": tag, "server": server, "sni": sni, "port": port,
                "via": "argo", "set_at": now_iso()}
    if meta_file in docs and isinstance(docs[meta_file], dict):
        docs[meta_file].update({"server": server, "port": port, "sni": sni,
                                "endpoint": endpoint})
        changed.append(meta_file)
    backup = {f: (f.read_bytes() if f.is_file() else None)
              for f in (*changed, marker_file)}
    try:
        for f in changed:
            write_json(f, docs[f])
        write_json(marker_file, endpoint)
    except Exception as e:
        for f, raw in backup.items():
            if raw is None:
                f.unlink(missing_ok=True)
            else:
                f.write_bytes(raw)
        raise CliError(EXIT_FAIL, f"写端点产物失败，已回滚: {e}")
    # 已发分享链接里是旧端点快照：走既有收口 regen-aggregate 刷新内容
    # （token 不变）。刷新失败不回滚端点，但如实上报，绝不假装链接已更新。
    refresh = {"status": "skipped"}
    if os.environ.get("SB_SHARE_REFRESH", "1") != "0":
        try:
            script = _share_script(env, "share.sh", "SB_SHARE_SH")
            p = subprocess.run(["bash", str(script), "regen-aggregate"],
                               capture_output=True, text=True, timeout=120,
                               env=_share_env(env))
            refresh = {"status": "ok" if p.returncode == 0 else "failed",
                       "exit_code": p.returncode}
            if p.returncode != 0:
                refresh["error"] = _clean_stderr(p.stderr)
        except CliError as e:
            refresh = {"status": "failed", "error": e.message}
        except Exception as e:  # noqa: BLE001
            refresh = {"status": "failed", "error": str(e)}
    data = {"tag": tag, "proto": proto, "transport": transport,
            "server": server, "sni": sni, "port": port, "previous": prev,
            "client_file": str(client_file),
            "endpoint_file": str(marker_file),
            "files_changed": [str(f) for f in (*changed, marker_file)],
            "server_config_changed": False, "restarted": False,
            "share_refresh": refresh}
    return Result(EXIT_OK, data,
                  f"已把节点 {tag} 客户端端点改为 {server}:{port}（sni={sni}）；"
                  "服务端监听未改、未重启")


# ---------------------------------------------------------------- node add
def gen_password(nbytes=18):
    return secrets.token_urlsafe(nbytes)


def ss_password(method, supplied):
    if supplied:
        return supplied
    m = re.search(r"aes-(128|256)-gcm|chacha20", method or "")
    size = 32 if (m and m.group(1) == "256") or "chacha20" in (method or "") else 16
    if (method or "").startswith("2022-"):
        return base64.b64encode(secrets.token_bytes(size)).decode()
    return gen_password()


def pick_port(used, planned=()):
    taken = set(used) | set(planned)
    for _ in range(1000):
        port = 20000 + secrets.randbelow(40000)
        if port not in taken:
            return port
    raise CliError(EXIT_FAIL, "无法分配空闲端口")


def cert_fingerprint(cert_path):
    exe = shutil.which("openssl")
    if not exe or not Path(cert_path).is_file():
        return None
    p = run([exe, "x509", "-in", cert_path, "-noout", "-fingerprint", "-sha256"], timeout=15)
    m = re.search(r"=([0-9A-Fa-f:]+)", p.stdout or "")
    return m.group(1).upper() if m else None



# ---- 真证书自动发现：无域名建 TLS 节点优先用本机已有真证书，
# 禁止静默 example.com 占位自签；无真证书才自签并显式警告。
def _cert_info(path):
    exe = shutil.which("openssl")
    if not exe: return None
    r = run([exe, "x509", "-in", str(path), "-noout", "-subject", "-issuer",
             "-enddate", "-ext", "subjectAltName"], timeout=10)
    if r.returncode != 0:
        r = run([exe, "x509", "-in", str(path), "-noout", "-subject",
                 "-issuer", "-enddate"], timeout=10)
        if r.returncode != 0: return None
    subj = re.search(r"subject=(.*)", r.stdout); iss = re.search(r"issuer=(.*)", r.stdout)
    sans = [d.lower() for d in re.findall(r"DNS:([A-Za-z0-9.*-]+)", r.stdout)]
    domains = [d for d in sans if not d.startswith("*.") and not d.endswith(".invalid")
               and d != "example.com"]
    exp = None
    m = re.search(r"notAfter=(.*)", r.stdout)
    if m:
        try: exp = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except Exception: pass
    trusted = bool(subj and iss and subj.group(1).strip() != iss.group(1).strip()
                   and domains and (exp is None or exp > datetime.now(timezone.utc)))
    return {"sans": sans, "domains": domains, "trusted": trusted, "expires": exp}

def _pair_key(cert):
    d, base = Path(cert).parent, Path(cert).name
    stem = re.sub(r"\.(crt|pem|cer)$", "", base)
    for cand in (d/"privkey.pem", d/(stem+".key"), d/"key.pem",
                 d/(stem.replace("fullchain","privkey")+".pem"),
                 d/(stem.replace("cert","key")+".pem")):
        if cand != Path(cert) and cand.is_file(): return cand
    return None

def find_real_cert(domain=""):
    """扫 letsencrypt/acme/catmi 真证书。返回 (cert,key,sni) 或 None。
    SB_CERT_SEARCH（冒号分隔）可覆盖搜索根（测试隔离用）。"""
    import glob as _glob
    roots = [x for x in os.environ.get("SB_CERT_SEARCH", "").split(":") if x] or \
        ["/etc/letsencrypt/live", "/root/.acme.sh", str(Path.home()/".acme.sh"),
         "/root/catmi"]
    pats = ("*/fullchain.pem", "*/cert.pem", "*/*.crt", "*/*.cer",
            "*/*/*.crt", "*/*/fullchain.pem", "*.crt", "*.pem")
    seen, cands = set(), []
    for root in roots:
        if not Path(root).is_dir(): continue
        for pat in pats:
            for f in sorted(_glob.glob(str(Path(root)/pat)))[:300]:
                if re.search(r"(privkey|[-_.]key\b|key[-_.])", Path(f).name, re.I): continue
                rp = os.path.realpath(f)
                if rp in seen: continue
                seen.add(rp)
                info = _cert_info(f)
                if not info or not info["trusted"]: continue
                key = _pair_key(f)
                if not key: continue
                if domain:
                    if not (domain in info["sans"] or any(
                            d.startswith("*.") and domain.endswith(d[1:])
                            for d in info["sans"])): continue
                    sni = domain
                else:
                    sni = info["domains"][0]
                catmi_score = 1 if "/catmi/" in f else 0
                # 必须优先 fullchain: cert.pem 只有叶证书, 客户端真验签
                # 会报 unknown authority (2026-12-30 RN 实测踩坑)
                chain_score = 2 if "fullchain" in Path(f).name else \
                    (1 if "chain" in Path(f).name else 0)
                cands.append((chain_score, catmi_score,
                              info["expires"] is not None, f, str(key), sni))
    if not cands: return None
    cands.sort(key=lambda x: (x[0], x[1], x[2]))
    _c, _s, _h, cert, key, sni = cands[-1]
    return cert, key, sni

def install_real_cert(env, cert, key, sni):
    """复制真证书到 $SB_ROOT/certs/real-<sni>.crt/.key（内核可读，
    源路径记 .src 供续期 hook 定位）。"""
    cert_dir = env.root / "certs"; cert_dir.mkdir(parents=True, exist_ok=True)
    crt = cert_dir / f"real-{sni}.crt"; k = cert_dir / f"real-{sni}.key"
    for src, dst, mode in ((cert, crt, 0o644), (key, k, 0o600)):
        tmp = dst.with_suffix(dst.suffix + ".tmp")
        shutil.copyfile(src, tmp); os.chmod(tmp, mode); os.replace(tmp, dst)
    (cert_dir / f"real-{sni}.src").write_text(f"{cert}\n{key}\n")
    return crt, k

def gen_self_signed(env, tag, sni):
    """openssl 生成 EC 自签证书到 SB_ROOT/certs/<tag>.crt/.key。"""
    exe = shutil.which("openssl")
    if not exe:
        raise CliError(EXIT_FAIL, "未找到 openssl，无法生成自签证书（请提供 --cert/--key）")
    cert_dir = env.root / "certs"
    cert_dir.mkdir(parents=True, exist_ok=True)
    crt, key = cert_dir / f"{tag}.crt", cert_dir / f"{tag}.key"
    base = [exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            # 90 天：Naive 的 cronet 拒绝长有效期证书（cert validity too long，365 天亦拒）
            "-nodes", "-days", "90", "-subj", f"/CN={sni}",
            "-keyout", str(key), "-out", str(crt)]
    p = run(base + ["-addext", f"subjectAltName=DNS:{sni}"], timeout=60)
    if p.returncode != 0:  # 老 openssl 无 -addext
        p = run(base, timeout=60)
    if p.returncode != 0 or not crt.is_file() or not key.is_file():
        raise CliError(EXIT_FAIL, f"自签证书生成失败: {(p.stderr or '').strip()[-500:]}")
    os.chmod(key, 0o600)
    return crt, key


def transport_obj(args, sni):
    t = getattr(args, "transport", None) or "tcp"
    if t == "tcp":
        return None
    path = getattr(args, "path", None) or "/"
    if t == "ws":
        return {"type": "ws", "path": path, "headers": {"Host": sni}}
    if t == "httpupgrade":
        return {"type": "httpupgrade", "path": path, "host": sni}
    if t == "http":
        return {"type": "http", "path": [path], "host": [sni]}
    if t == "grpc":
        return {"type": "grpc", "service_name": getattr(args, "service_name", None) or "grpc"}
    raise CliError(EXIT_USAGE, f"不支持的 transport: {t}")


def reality_keypair(env):
    if not (env.bin.is_file() and os.access(env.bin, os.X_OK)):
        raise CliError(EXIT_FAIL, f"reality 需要 SB_BIN 生成密钥对，但 {env.bin} 不存在/不可执行")
    p = run([env.bin, "generate", "reality-keypair"], timeout=30)
    out = (p.stdout or "") + (p.stderr or "")
    priv = re.search(r"PrivateKey:\s*(\S+)", out)
    pub = re.search(r"PublicKey:\s*(\S+)", out)
    if p.returncode != 0 or not priv or not pub:
        raise CliError(EXIT_FAIL, f"SB_BIN generate reality-keypair 失败: {out.strip()[-500:]}")
    return priv.group(1), pub.group(1)


def build_node(env, proto, args):
    """校验并构造 (inbounds, outbound(s), meta, files)。不写盘（证书在事务内生成）。"""
    if proto not in PROTOCOLS:
        raise CliError(EXIT_USAGE, f"未知协议: {proto}（可选: {', '.join(PROTOCOLS)}）")
    meta_info = PROTOCOLS[proto]
    tag = getattr(args, "tag", None) or f"{proto}01"
    if not TAG_RE.match(tag):
        raise CliError(EXIT_USAGE, f"非法 tag: {tag}（仅字母数字 ._-）")
    transport = getattr(args, "transport", None) or "tcp"
    if transport != "tcp" and proto not in TRANSPORT_PROTOS:
        raise CliError(EXIT_USAGE, f"协议 {proto} 不支持 transport={transport}")
    flow = getattr(args, "flow", None)
    if proto == "reality" and not flow and transport == "tcp":
        flow = "xtls-rprx-vision"
    if flow and transport != "tcp":
        raise CliError(EXIT_USAGE, "flow（如 xtls-rprx-vision）不能与 ws/grpc/http 等 transport 同用")

    tags, ports = used_tags_ports(env)
    if tag in tags:
        raise CliError(EXIT_CONFLICT, f"tag 已存在: {tag}")
    port = getattr(args, "port", None)
    if port is not None:
        if not (1 <= int(port) <= 65535):
            raise CliError(EXIT_USAGE, f"非法端口: {port}")
        port = int(port)
        if port in ports:
            raise CliError(EXIT_CONFLICT, f"端口已被现有节点占用: {port}")
    else:
        port = pick_port(ports)
    listen = getattr(args, "listen", None) or "::"
    domain = getattr(args, "domain", None)
    # SNI 默认值：Reality/ShadowTLS 借真实站点；TLS 协议的 example.com
    # 只是无真证书自签时的兜底（insecure=true + 显式警告，真证书发现
    # 会覆盖为证书域名）；无 TLS 的协议（SS/Snell）没有 SNI 概念，
    # 绝不写 example.com 占位进 meta/产物误导分享与校验。
    if proto in ("reality", "shadowtls"):
        _default_sni = "www.microsoft.com"
    elif meta_info["tls"] == "tls":
        _default_sni = "example.com"
    else:
        _default_sni = ""
    sni = getattr(args, "sni", None) or domain or _default_sni
    # --domain 只作 SNI/证书域名，绝不当客户端连接地址：域名（尤其经
    # Cloudflare 代理）+ 非标端口公网连不通。连接地址默认公网 IP 直连，
    # 要走 CDN/隧道域名须显式 --server <域名> --port 443 或 set-endpoint。
    server = getattr(args, "server", None) or detect_public_ipv4() or "127.0.0.1"
    username = getattr(args, "username", None) or "user"
    uid = getattr(args, "uuid", None) or str(uuid_mod.uuid4())
    password = getattr(args, "password", None) or gen_password()
    warnings = []
    if domain and not getattr(args, "server", None):
        warnings.append(
            f"--domain {domain} 仅用作 SNI/证书域名，客户端 server 已填"
            f"公网地址 {server} 直连（域名+非标端口经 CDN 不通）；"
            "走 CDN/隧道请显式 --server <域名> --port 443 或 set-endpoint")
    if server == "127.0.0.1" and not getattr(args, "server", None):
        warnings.append("未能探测公网地址，客户端配置 server 暂填 127.0.0.1，请用 --server 指定服务器地址后重建")

    # TLS / 证书
    cert_arg, key_arg = getattr(args, "cert", None), getattr(args, "key", None)
    if bool(cert_arg) != bool(key_arg):
        raise CliError(EXIT_USAGE, "--cert 与 --key 必须同时提供")
    tls_mode, cert_path, key_path = "none", None, None
    _src_c = _src_k = None
    if meta_info["tls"] == "tls":
        if cert_arg:
            if not Path(cert_arg).is_file():
                raise CliError(EXIT_NOT_FOUND, f"证书文件不存在: {cert_arg}")
            if not Path(key_arg).is_file():
                raise CliError(EXIT_NOT_FOUND, f"私钥文件不存在: {key_arg}")
            tls_mode, cert_path, key_path = "provided", str(cert_arg), str(key_arg)
            if not (getattr(args, "sni", None) or domain):
                # 未给 SNI/domain 时从证书 SAN 取，避免占位 SNI 与证书
                # 不匹配导致 insecure=false 下客户端校验必失败。
                _info = _cert_info(cert_arg)
                if _info and _info["domains"]:
                    sni = _info["domains"][0]
                    warnings.append(f"SNI 已自动取证书域名 {sni}")
        elif not getattr(args, "self_signed", False) and \
                (found := find_real_cert(domain or "")):
            # 无 cert 且未显式自签：自动选本机真证书域名，正常校验
            _src_c, _src_k, sni = found
            tls_mode = "real-cert"
            cert_path = str(env.root / "certs" / f"real-{sni}.crt")
            key_path = str(env.root / "certs" / f"real-{sni}.key")
            warnings.append(f"已自动使用本机真证书 {sni}（SNI 同步为该域名）")
        else:
            # 无真证书（或显式 --self-signed）才自签，并显式警告
            tls_mode = "self-signed"
            cert_path = str(env.root / "certs" / f"{tag}.crt")
            key_path = str(env.root / "certs" / f"{tag}.key")
            warnings.append(
                f"警告：本机未找到可用真证书，已自签证书（SNI={sni}），"
                "客户端将跳过证书校验（insecure）；请申请真证书后重建，"
                "不要长期使用占位/自签。")
    elif cert_arg:
        warnings.append(f"协议 {proto} 不使用 --cert/--key，已忽略")
    insecure = tls_mode == "self-signed"

    def server_tls(alpn=None):
        tls = {"enabled": True, "server_name": sni,
               "certificate_path": cert_path, "key_path": key_path}
        if alpn:
            tls["alpn"] = alpn
        return tls

    def client_tls(alpn=None):
        tls = {"enabled": True, "server_name": sni, "insecure": insecure}
        if alpn:
            tls["alpn"] = alpn
        return tls

    base_in = {"type": None, "tag": tag, "listen": listen, "listen_port": port}
    base_out = {"type": None, "tag": tag, "server": server, "server_port": port}
    inbounds, outbounds, creds = [], [], {}
    tr = transport_obj(args, sni) if proto in TRANSPORT_PROTOS else None

    if proto == "reality":
        priv, pub = reality_keypair(env)
        sid = secrets.token_hex(8)
        ib = {**base_in, "type": "vless",
              "users": [{"name": username, "uuid": uid, **({"flow": flow} if flow else {})}],
              "tls": {"enabled": True, "server_name": sni,
                      "reality": {"enabled": True,
                                  "handshake": {"server": sni, "server_port": 443},
                                  "private_key": priv, "short_id": [sid]}}}
        ob = {**base_out, "type": "vless", "uuid": uid,
              **({"flow": flow} if flow else {}),
              "tls": {"enabled": True, "server_name": sni,
                      "utls": {"enabled": True, "fingerprint": "chrome"},
                      "reality": {"enabled": True, "public_key": pub, "short_id": sid}}}
        if tr:
            ib["transport"], ob["transport"] = tr, tr
        inbounds, outbounds = [ib], [ob]
        creds = {"uuid": uid, "flow": flow, "public_key": pub, "short_id": sid}
        tls_mode = "reality"
    elif proto in ("vless", "vmess", "trojan"):
        if proto == "vless":
            user = {"name": username, "uuid": uid, **({"flow": flow} if flow else {})}
            ob = {**base_out, "type": "vless", "uuid": uid,
                  **({"flow": flow} if flow else {}), "tls": client_tls()}
            creds = {"uuid": uid, "flow": flow}
        elif proto == "vmess":
            user = {"name": username, "uuid": uid, "alterId": 0}
            ob = {**base_out, "type": "vmess", "uuid": uid, "security": "auto",
                  "alter_id": 0, "tls": client_tls()}
            creds = {"uuid": uid}
        else:
            user = {"name": username, "password": password}
            ob = {**base_out, "type": "trojan", "password": password, "tls": client_tls()}
            creds = {"password": password}
        ib = {**base_in, "type": proto, "users": [user], "tls": server_tls()}
        if tr:
            ib["transport"], ob["transport"] = tr, tr
        inbounds, outbounds = [ib], [ob]
    elif proto == "shadowsocks":
        method = getattr(args, "method", None) or "2022-blake3-aes-128-gcm"
        pw = ss_password(method, getattr(args, "password", None))
        inbounds = [{**base_in, "type": "shadowsocks", "method": method, "password": pw}]
        outbounds = [{**base_out, "type": "shadowsocks", "method": method, "password": pw}]
        creds = {"method": method, "password": pw}
    elif proto == "tuic":
        congestion = getattr(args, "congestion", None) or "bbr"
        inbounds = [{**base_in, "type": "tuic",
                     "users": [{"name": username, "uuid": uid, "password": password}],
                     "congestion_control": congestion, "tls": server_tls(["h3"])}]
        outbounds = [{**base_out, "type": "tuic", "uuid": uid, "password": password,
                      "congestion_control": congestion, "tls": client_tls(["h3"])}]
        creds = {"uuid": uid, "password": password, "congestion_control": congestion}
    elif proto == "hysteria2":
        ib = {**base_in, "type": "hysteria2",
              "users": [{"name": username, "password": password}], "tls": server_tls(["h3"])}
        ob = {**base_out, "type": "hysteria2", "password": password, "tls": client_tls(["h3"])}
        if getattr(args, "up_mbps", None):
            ib["up_mbps"], ob["down_mbps"] = int(args.up_mbps), int(args.up_mbps)
        if getattr(args, "down_mbps", None):
            ib["down_mbps"], ob["up_mbps"] = int(args.down_mbps), int(args.down_mbps)
        obfs_pw = getattr(args, "obfs_password", None)
        obfs_type = getattr(args, "obfs_type", None)
        if obfs_type and not obfs_pw:
            obfs_pw = gen_password()
        if obfs_pw:
            obfs = {"type": obfs_type or "salamander", "password": obfs_pw}
            ib["obfs"], ob["obfs"] = obfs, dict(obfs)
            creds["obfs"] = obfs
        if getattr(args, "masquerade", None):
            ib["masquerade"] = args.masquerade
        if getattr(args, "bbr_profile", None):
            ib["bbr_profile"] = ob["bbr_profile"] = args.bbr_profile
        if getattr(args, "disable_chrome_parrot", False):
            ob["disable_chrome_parrot"] = True  # 客户端 QUIC 指纹选项（sing-box 1.14+）
        inbounds, outbounds = [ib], [ob]
        creds.update({"password": password})
    elif proto == "anytls":
        inbounds = [{**base_in, "type": "anytls",
                     "users": [{"name": username, "password": password}],
                     "tls": server_tls(["h2", "http/1.1"])}]
        outbounds = [{**base_out, "type": "anytls", "password": password,
                      "tls": client_tls(["h2", "http/1.1"])}]
        creds = {"password": password}
    elif proto == "naive":
        inbounds = [{**base_in, "type": "naive",
                     "users": [{"username": username, "password": password}],
                     "tls": {"enabled": True, "certificate_path": cert_path, "key_path": key_path}}]
        # naive 客户端 TLS 只支持 server_name/certificate 等，无 insecure 字段
        ob_tls = {"enabled": True, "server_name": sni}
        outbounds = [{**base_out, "type": "naive", "username": username,
                      "password": password, "tls": ob_tls}]
        creds = {"username": username, "password": password}
        warnings.append("naive 客户端需带 libcronet.so 的构建；自签证书时客户端配置内嵌证书 PEM 做 pin")
    elif proto == "shadowtls":
        inner_tag = f"{tag}-inner"
        if inner_tag in tags:
            raise CliError(EXIT_CONFLICT, f"tag 已存在: {inner_tag}")
        inner_port = pick_port(ports, planned=[port])
        method = getattr(args, "method", None) or "2022-blake3-aes-128-gcm"
        ss_pw = ss_password(method, None)
        inbounds = [
            {**base_in, "type": "shadowtls", "version": 3, "detour": inner_tag,
             "handshake": {"server": sni, "server_port": 443}, "strict_mode": True,
             "users": [{"name": username, "password": password}]},
            {"type": "shadowsocks", "tag": inner_tag, "listen": "127.0.0.1",
             "listen_port": inner_port, "method": method, "password": ss_pw},
        ]
        # 客户端外壳 tag 与菜单/batch (shadowtls.sh) 统一为 "<tag>-out"。
        # 旧版 sbcli 写 "<tag>-shadowtls", 而 share.sh 一致性校验只认 "-out",
        # 于是 sbcli 建的 shadowtls 节点分享必被误判"产物旧"中止 (节点其实
        # 活着)。校验侧已兼容两种后缀救存量产物, 新产物统一一种命名。
        outbounds = [
            {"type": "shadowsocks", "tag": tag, "detour": f"{tag}-out",
             "method": method, "password": ss_pw},
            {"type": "shadowtls", "tag": f"{tag}-out", "server": server,
             "server_port": port, "version": 3, "password": password,
             "tls": {"enabled": True, "server_name": sni}},
        ]
        creds = {"password": password, "inner_method": method, "inner_password": ss_pw,
                 "inner_port": inner_port}
        tls_mode = "shadowtls"
    elif proto == "snell":
        version = int(getattr(args, "version", None) or 5)
        if version not in (5, 6):
            raise CliError(EXIT_USAGE, "snell --version 只支持 5 或 6（服务端）")
        psk = getattr(args, "psk", None) or getattr(args, "password", None) or gen_password(24)
        if version == 6 and len(psk.encode()) < 12:
            raise CliError(EXIT_USAGE, "snell v6 PSK 至少 12 字节")
        inbounds = [{**base_in, "type": "snell", "version": version, "psk": psk}]
        # 服务端 v5 ↔ 客户端 v4（同线格式），v6 ↔ v6
        outbounds = [{**base_out, "type": "snell",
                      "version": 4 if version == 5 else 6, "psk": psk}]
        creds = {"psk": psk, "server_version": version,
                 "client_version": 4 if version == 5 else 6}
    else:  # pragma: no cover
        raise CliError(EXIT_USAGE, f"未知协议: {proto}")

    cfg_file = env.config_dir / f"{proto}-{tag}.json"
    client_file = env.out_dir / f"sb_client-{tag}.json"
    meta_file = env.out_dir / f"sb_meta-{tag}.json"
    for f in (cfg_file, client_file, meta_file):
        if f.exists():
            raise CliError(EXIT_CONFLICT, f"目标文件已存在（疑似重名节点）: {f}")
    meta = {
        "tag": tag, "proto": proto, "server": server, "port": port, "listen": listen,
        "sni": sni, "transport": transport, "created_at": now_iso(),
        "config_file": str(cfg_file), "client_file": str(client_file),
        "credentials": creds, "exposure": meta_info["exposure"], "risk": meta_info["risk"],
        "recommended": meta_info["recommended"], "warnings": warnings,
        "tls": {"mode": tls_mode, "cert": cert_path, "key": key_path,
                "insecure": insecure, "cert_sha256": None,
                "note": ("自签证书：客户端 tls.insecure=true，或 pin 证书 SHA256 指纹（cert_sha256）"
                         if insecure else None)},
    }
    return {"tag": tag, "proto": proto, "port": port, "inbounds": inbounds,
            "outbounds": outbounds, "meta": meta, "cfg_file": cfg_file,
            "client_file": client_file, "meta_file": meta_file, "tls_mode": tls_mode,
            "real_cert_src": (_src_c, _src_k) if tls_mode == "real-cert" else None}


def add_node(env, proto, args):
    spec = build_node(env, proto, args)
    extra = [spec["client_file"], spec["meta_file"]]
    if spec["tls_mode"] in ("self-signed", "real-cert"):
        extra += [Path(spec["meta"]["tls"]["cert"]), Path(spec["meta"]["tls"]["key"])]

    def do_write():
        if spec["tls_mode"] == "self-signed":
            crt, _key = gen_self_signed(env, spec["tag"], spec["meta"]["sni"])
            spec["meta"]["tls"]["cert_sha256"] = cert_fingerprint(crt)
            if proto == "naive":  # 内嵌 PEM pin（naive 客户端无 insecure）
                pem = crt.read_text(encoding="utf-8").strip().splitlines()
                spec["outbounds"][0]["tls"]["certificate"] = pem
        elif spec["tls_mode"] == "real-cert" and spec.get("real_cert_src"):
            crt, _key = install_real_cert(env, spec["real_cert_src"][0],
                                          spec["real_cert_src"][1],
                                          spec["meta"]["sni"])
            spec["meta"]["tls"]["cert_sha256"] = cert_fingerprint(crt)
        elif spec["meta"]["tls"]["cert"]:
            spec["meta"]["tls"]["cert_sha256"] = cert_fingerprint(spec["meta"]["tls"]["cert"])
        write_json(spec["cfg_file"], {"inbounds": spec["inbounds"]})
        write_json(spec["client_file"], {"outbounds": spec["outbounds"]})
        write_json(spec["meta_file"], spec["meta"])
        return spec

    spec, svc = transact(env, do_write, extra_paths=extra,
                         no_restart=getattr(args, "no_restart", False))
    m = spec["meta"]
    data = {"tag": m["tag"], "proto": proto, "server": m["server"], "port": m["port"],
            "listen": m["listen"], "sni": m["sni"], "transport": m["transport"],
            "config_file": m["config_file"], "client_file": m["client_file"],
            "meta_file": str(spec["meta_file"]), "credentials": m["credentials"],
            "tls": m["tls"], "warnings": m["warnings"], **svc}
    return data


def cmd_node_add(env, args):
    data = add_node(env, args.proto, args)
    # 收口：刷新聚合产物与已发 all 分享，否则新节点进不了已有链接
    data["share_refresh"] = _share_refresh(env)
    text = (f"已添加 {data['proto']} 节点 {data['tag']} {data['server']}:{data['port']}\n"
            f"config={data['config_file']}\nclient={data['client_file']}\nmeta={data['meta_file']}\n"
            f"credentials={json.dumps(data['credentials'], ensure_ascii=False)}")
    if data["warnings"]:
        text += "\n警告: " + "；".join(data["warnings"])
    return Result(EXIT_OK, data, text)


# ---------------------------------------------------------------- batch
def cmd_batch_list(env, args):
    items = [{"proto": p, "exposure": m["exposure"], "risk": m["risk"],
              "recommended": m["recommended"], "tls": m["tls"], "desc": m["desc"]}
             for p, m in PROTOCOLS.items()]
    data = {"protocols": items, "recommended": RECOMMENDED}
    lines = [f"{i['proto']}\texposure={i['exposure']}\trisk={i['risk']}"
             f"\trecommended={str(i['recommended']).lower()}\t{i['desc']}" for i in items]
    return Result(EXIT_OK, data, "\n".join(lines))


def batch_select(args):
    chosen = [bool(getattr(args, "select", None)), bool(getattr(args, "recommended", False)),
              bool(getattr(args, "all", False))]
    if sum(chosen) > 1:
        raise CliError(EXIT_USAGE, "--select / --recommended / --all 只能选一个")
    if getattr(args, "all", False):
        return list(PROTOCOLS), "all"
    if getattr(args, "select", None):
        protos = []
        for p in args.select.split(","):
            p = p.strip()
            if not p:
                continue
            if p not in PROTOCOLS:
                raise CliError(EXIT_USAGE, f"未知协议: {p}（可选: {', '.join(PROTOCOLS)}）")
            if p not in protos:
                protos.append(p)
        if not protos:
            raise CliError(EXIT_USAGE, "--select 为空")
        return protos, "select"
    return list(RECOMMENDED), "recommended"


def cmd_batch_add(env, args):
    protos, mode = batch_select(args)
    if mode == "all":
        log("警告: --all 将创建全部 11 个协议节点，暴露面最大（公开端口/CDN/UDP/兼容型全开），"
            "请确认防火墙与风险")
        if not getattr(args, "yes", False) and not getattr(args, "dry_run", False):
            raise CliError(EXIT_USAGE, "batch add --all 必须加 --yes 确认（或先 --dry-run 预览）")
    if bool(getattr(args, "cert", None)) != bool(getattr(args, "key", None)):
        raise CliError(EXIT_USAGE, "--cert 与 --key 必须同时提供")

    used_tags, used_ports = used_tags_ports(env)
    planned_ports, planned_tags, plan = [], set(), []
    next_port = getattr(args, "port_start", None)
    if next_port is not None and not (1 <= int(next_port) <= 65535):
        raise CliError(EXIT_USAGE, f"非法 --port-start: {next_port}")
    for proto in protos:
        if next_port is not None:
            port = int(next_port)
            while port in used_ports or port in planned_ports:
                port += 1
            if port > 65535:
                raise CliError(EXIT_USAGE, "--port-start 起可用端口不足")
            next_port = port + 1
        else:
            port = pick_port(used_ports, planned_ports)
        planned_ports.append(port)
        # tag 避开已用/已规划：恒 proto01 会与现存节点必冲突（dry-run 也一样）
        seq = 1
        while f"{proto}{seq:02d}" in used_tags or f"{proto}{seq:02d}" in planned_tags:
            seq += 1
        tag = f"{proto}{seq:02d}"
        planned_tags.add(tag)
        plan.append({"proto": proto, "tag": tag, "port": port,
                     "exposure": PROTOCOLS[proto]["exposure"],
                     "risk": PROTOCOLS[proto]["risk"],
                     "recommended": PROTOCOLS[proto]["recommended"]})

    if getattr(args, "dry_run", False):
        data = {"dry_run": True, "mode": mode, "plan": plan}
        lines = [f"[dry-run] {i['proto']}\t{i['tag']}\tport={i['port']}"
                 f"\texposure={i['exposure']}\trisk={i['risk']}" for i in plan]
        return Result(EXIT_OK, data, "\n".join(lines))

    results = []
    for item in plan:
        node_args = argparse.Namespace(
            tag=item["tag"], port=item["port"],
            listen=getattr(args, "listen", None), server=getattr(args, "server", None),
            domain=getattr(args, "domain", None), sni=getattr(args, "domain", None),
            cert=getattr(args, "cert", None), key=getattr(args, "key", None),
            self_signed=getattr(args, "self_signed", False),
            uuid=None, password=None, username=None, transport="tcp", path=None,
            service_name=None, flow=None, method=None, congestion=None,
            obfs_password=None, obfs_type=None, up_mbps=None, down_mbps=None,
            version=None, psk=None, masquerade=None, bbr_profile=None,
            disable_chrome_parrot=False, no_restart=getattr(args, "no_restart", False))
        try:
            data = add_node(env, item["proto"], node_args)
            results.append({"proto": item["proto"], "tag": item["tag"], "port": item["port"],
                            "ok": True, "code": EXIT_OK, "error": None, "data": data})
            log(f"batch: {item['proto']} ok ({item['tag']}:{item['port']})")
        except CliError as e:
            results.append({"proto": item["proto"], "tag": item["tag"], "port": item["port"],
                            "ok": False, "code": e.code, "error": e.message, "data": e.data})
            log(f"batch: {item['proto']} 失败 code={e.code}: {e.message}")
    ok_n = sum(1 for r in results if r["ok"])
    # 收口只做一次：逐节点刷新会反复重建聚合/打分享服务
    refresh = _share_refresh(env) if ok_n else {"status": "skipped"}
    data = {"dry_run": False, "mode": mode, "plan": plan, "results": results,
            "succeeded": ok_n, "failed": len(results) - ok_n,
            "share_refresh": refresh}
    lines = [f"{r['proto']}\t{r['tag']}\tport={r['port']}\t"
             + ("ok" if r["ok"] else f"FAIL code={r['code']}: {r['error']}") for r in results]
    if ok_n == len(results):
        return Result(EXIT_OK, data, "\n".join(lines))
    if ok_n > 0:
        raise CliError(EXIT_PARTIAL, f"批量部分成功: {ok_n}/{len(results)}", data)
    raise CliError(EXIT_FAIL, f"批量全部失败: 0/{len(results)}", data)


# ---------------------------------------------------------------- kernel
def arch_name():
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "amd64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    raise CliError(EXIT_FAIL, f"不支持的架构: {platform.machine()}（仅 amd64/arm64）")


def http_get(url, timeout=120):
    req = urllib.request.Request(url, headers={"User-Agent": "sbcli/1.0",
                                               "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except (urllib.error.URLError, OSError) as e:
        raise CliError(EXIT_FAIL, f"下载失败 {url}: {e}")


def kernel_install(env, version=None):
    """官方 GitHub release tarball → 校验 digest → 备份旧 bin/lib → 安装 → check/验活 → 失败回滚。"""
    env.ensure_dirs()
    arch = arch_name()
    api = (os.environ.get("SB_GITHUB_API_BASE") or "https://api.github.com").rstrip("/")
    if version:
        v = version.lstrip("v")
        url = f"{api}/repos/SagerNet/sing-box/releases/tags/v{v}"
    else:
        url = f"{api}/repos/SagerNet/sing-box/releases/latest"
    try:
        release = json.loads(http_get(url, timeout=60))
    except json.JSONDecodeError as e:
        raise CliError(EXIT_FAIL, f"GitHub release API 返回非法 JSON: {e}")
    tag_name = release.get("tag_name") or ""
    ver = tag_name.lstrip("v") or (version or "").lstrip("v")
    if not ver:
        raise CliError(EXIT_FAIL, "无法确定 sing-box 版本（release 无 tag_name）")
    asset_name = f"sing-box-{ver}-linux-{arch}.tar.gz"
    asset = next((a for a in release.get("assets") or [] if a.get("name") == asset_name), None)
    if not asset:
        raise CliError(EXIT_FAIL, f"release {tag_name} 无资产 {asset_name}")
    digest = asset.get("digest") or ""
    expected_sha = digest.split(":", 1)[1].lower() if digest.startswith("sha256:") else None
    log(f"kernel: 下载 {asset_name}（{tag_name}）")
    blob = http_get(asset["browser_download_url"], timeout=300)
    actual_sha = hashlib.sha256(blob).hexdigest()
    if expected_sha and actual_sha != expected_sha:
        raise CliError(EXIT_FAIL, f"sha256 校验失败: 期望 {expected_sha}，实际 {actual_sha}")
    if not expected_sha:
        log("警告: GitHub API 未提供 digest，未做 sha256 校验")

    was_active = service_active(env)
    with tempfile.TemporaryDirectory(prefix="sbcli-kernel-") as td:
        td = Path(td)
        tar_path = td / asset_name
        tar_path.write_bytes(blob)
        try:
            with tarfile.open(tar_path, "r:gz") as tf:
                members = [m for m in tf.getmembers() if m.isfile()]
                bin_m = next((m for m in members if Path(m.name).name == "sing-box"), None)
                lib_m = next((m for m in members if Path(m.name).name == "libcronet.so"), None)
                if not bin_m:
                    raise CliError(EXIT_FAIL, f"{asset_name} 内未找到 sing-box 二进制")
                for m, dest in ((bin_m, td / "sing-box"), (lib_m, td / "libcronet.so")):
                    if m is None:
                        continue
                    src = tf.extractfile(m)
                    if src is None:
                        raise CliError(EXIT_FAIL, f"无法提取 {m.name}")
                    dest.write_bytes(src.read())
        except tarfile.TarError as e:
            raise CliError(EXIT_FAIL, f"tarball 解压失败: {e}")

        backup_dir = env.backup_dir / "kernel-prev"
        _backup_kernel(env, backup_dir)
        try:
            _install_kernel_files(env, td / "sing-box",
                                  (td / "libcronet.so") if (td / "libcronet.so").is_file() else None)
            ok, out, _ = check_config(env)
            if not ok:
                raise CliError(EXIT_FAIL, f"新内核 check 配置失败: {out[-2000:]}")
            if was_active:
                restart_and_verify(env)
        except BaseException:
            log("kernel: 安装失败，自动回滚旧内核")
            _restore_kernel(env, backup_dir)
            if was_active:
                try:
                    systemctl(env, "restart")
                    wait_active(env, True, tries=10)
                except Exception as e:
                    log(f"警告: 回滚后重启服务失败: {e}")
            raise
    new_version, _ = kernel_version(env)
    return {"version": new_version or ver, "release": tag_name, "asset": asset_name,
            "arch": arch, "sha256": actual_sha, "digest_verified": bool(expected_sha),
            "bin": str(env.bin), "libcronet": str(env.bin.parent / "libcronet.so"),
            "libcronet_installed": (env.bin.parent / "libcronet.so").is_file(),
            "backup": str(backup_dir), "was_active": was_active,
            "restarted": was_active}


def _backup_kernel(env, backup_dir: Path):
    if backup_dir.is_dir():
        shutil.rmtree(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    if env.bin.is_file():
        shutil.copy2(env.bin, backup_dir / "sing-box")
    lib = env.bin.parent / "libcronet.so"
    if lib.is_file():
        shutil.copy2(lib, backup_dir / "libcronet.so")
    write_json(backup_dir / "manifest.json",
               {"backed_up_at": now_iso(), "bin": str(env.bin),
                "had_bin": env.bin.is_file(), "had_libcronet": lib.is_file()}, mode=0o644)


def _install_kernel_files(env, new_bin: Path, new_lib):
    env.bin.parent.mkdir(parents=True, exist_ok=True)
    tmp = env.bin.with_name(env.bin.name + f".tmp{os.getpid()}")
    shutil.copy2(new_bin, tmp)
    os.chmod(tmp, 0o755)
    os.replace(tmp, env.bin)
    lib_dest = env.bin.parent / "libcronet.so"
    if new_lib is not None:
        tmp_lib = lib_dest.with_name(lib_dest.name + f".tmp{os.getpid()}")
        shutil.copy2(new_lib, tmp_lib)
        os.chmod(tmp_lib, 0o755)
        os.replace(tmp_lib, lib_dest)
    elif lib_dest.exists():
        lib_dest.unlink()  # 新包无 libcronet，旧 lib 与新 bin 不匹配，移除（已备份）


def _restore_kernel(env, backup_dir: Path):
    old_bin, old_lib = backup_dir / "sing-box", backup_dir / "libcronet.so"
    if old_bin.is_file():
        _install_kernel_files(env, old_bin, old_lib if old_lib.is_file() else None)
    else:
        env.bin.unlink(missing_ok=True)
        (env.bin.parent / "libcronet.so").unlink(missing_ok=True)


def cmd_kernel(env, args):
    if args.action == "status":
        data = status_data(env)
        data["arch"] = arch_name() if platform.machine().lower() in (
            "x86_64", "amd64", "aarch64", "arm64") else platform.machine()
        if not data["bin_exists"]:
            raise CliError(EXIT_NOT_FOUND, f"sing-box 内核不存在: {env.bin}", data)
        return Result(EXIT_OK, data,
                      f"version={data['version']} bin={data['bin']} "
                      f"libcronet={data['libcronet_exists']} service={data['service_state']}")
    if args.action in ("install", "update"):
        data = kernel_install(env, getattr(args, "version", None) if args.action == "install" else None)
        return Result(EXIT_OK, data, f"内核已安装 {data['version']}（{data['asset']}）")
    if args.action == "rollback":
        backup_dir = env.backup_dir / "kernel-prev"
        if not (backup_dir / "sing-box").is_file():
            raise CliError(EXIT_NOT_FOUND, f"无内核备份可回滚: {backup_dir}/sing-box")
        was_active = service_active(env)
        state, _ = service_state(env)
        with tempfile.TemporaryDirectory(prefix="sbcli-kernel-undo-") as td:
            undo = Path(td)
            _backup_kernel(env, undo / "cur")
            try:
                _restore_kernel(env, backup_dir)
                ok, out, _ = check_config(env)
                if not ok:
                    raise CliError(EXIT_FAIL, f"回滚后 check 配置失败: {out[-2000:]}")
                restarted = False
                if was_active:  # 仅原本运行才重启验活；未装 unit/未运行不擅自启动
                    restart_and_verify(env)
                    restarted = True
                else:
                    log("服务原本未运行，跳过重启验活")
            except BaseException:
                _restore_kernel(env, undo / "cur")
                if was_active:
                    try:
                        systemctl(env, "restart")
                        wait_active(env, True, tries=10)
                    except Exception:
                        pass
                raise
        version, _ = kernel_version(env)
        data = {"version": version, "bin": str(env.bin), "backup": str(backup_dir),
                "was_active": was_active, "restarted": restarted}
        return Result(EXIT_OK, data, f"内核已回滚到 {version}")
    raise CliError(EXIT_USAGE, f"未知 kernel 动作: {args.action}")


# ---------------------------------------------------------------- config check/backup/restore
def cmd_config(env, args):
    if args.action == "check":
        if not (env.bin.is_file() and os.access(env.bin, os.X_OK)):
            raise CliError(EXIT_NOT_FOUND, f"SB_BIN 不存在或不可执行: {env.bin}")
        # 先本地 JSON 校验，给出明确文件
        bad = []
        if env.config_dir.is_dir():
            for f in sorted(env.config_dir.glob("*.json")):
                try:
                    read_json(f)
                except Exception as e:
                    bad.append({"file": str(f), "error": str(e)})
        if bad:
            raise CliError(EXIT_CONFLICT, f"config JSON 非法: {bad[0]['file']}: {bad[0]['error']}",
                           {"ok": False, "bad_files": bad})
        ok, out, _ = check_config(env)
        nodes, endpoints, files = scan_config(env)
        data = {"ok": ok, "output": out, "config_dir": str(env.config_dir),
                "files": len(files), "nodes": len([n for n in nodes if n.get("tag")]),
                "endpoints": len(endpoints)}
        if not ok:
            raise CliError(EXIT_CONFLICT, f"sing-box check 失败: {out[-2000:]}", data)
        return Result(EXIT_OK, data, f"config check ok（{len(files)} 文件）")
    if args.action == "backup":
        env.ensure_dirs()
        name = getattr(args, "name", None) or (
            "config-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
        if not TAG_RE.match(name):
            raise CliError(EXIT_USAGE, f"非法备份名: {name}")
        dest = env.backup_dir / name
        if dest.exists():
            raise CliError(EXIT_CONFLICT, f"备份已存在: {dest}")
        dest.mkdir(parents=True)
        count = 0
        if env.config_dir.is_dir():
            for f in sorted(env.config_dir.iterdir()):
                if f.is_file():
                    shutil.copy2(f, dest / f.name)
                    count += 1
        write_json(dest / "manifest.json",
                   {"name": name, "created_at": now_iso(),
                    "config_dir": str(env.config_dir), "files": count}, mode=0o644)
        data = {"name": name, "path": str(dest), "files": count}
        return Result(EXIT_OK, data, f"已备份 config → {dest}（{count} 文件）")
    if args.action == "restore":
        if not getattr(args, "yes", False):
            raise CliError(EXIT_USAGE, "config restore 必须加 --yes")
        src = Path(args.name)
        if not src.is_absolute():
            src = env.backup_dir / args.name
        src = src.resolve()
        if env.backup_dir.resolve() not in src.parents and src != env.backup_dir.resolve():
            raise CliError(EXIT_USAGE, f"restore 来源必须位于 SB_BACKUP_DIR 内: {src}")
        if not src.is_dir():
            raise CliError(EXIT_NOT_FOUND, f"备份不存在: {src}")

        def do_restore():
            if env.config_dir.is_dir():
                shutil.rmtree(env.config_dir)
            env.config_dir.mkdir(parents=True)
            count = 0
            for f in sorted(src.iterdir()):
                if f.is_file() and f.name != "manifest.json":
                    shutil.copy2(f, env.config_dir / f.name)
                    count += 1
            return {"restored_from": str(src), "files": count}

        data, svc = transact(env, do_restore,
                             no_restart=getattr(args, "no_restart", False))
        data.update(svc)
        return Result(EXIT_OK, data, f"已从 {src} 恢复 config（{data['files']} 文件）")
    raise CliError(EXIT_USAGE, f"未知 config 动作: {args.action}")


# ---------------------------------------------------------------- endpoint (wireguard)
def cmd_endpoint_list(env, args):
    _nodes, endpoints, _ = scan_config(env)
    items = []
    for e in endpoints:
        ep = dict(e["endpoint"])
        ep.pop("private_key", None)  # 私钥永不回显
        items.append({"tag": e["tag"], "type": e["type"], "file": e["file"], "endpoint": ep})
    data = {"endpoints": items, "count": len(items)}
    lines = [f"{i['tag']}\t{i['type']}\t{i['file']}" for i in items] or ["(无 endpoint)"]
    return Result(EXIT_OK, data, "\n".join(lines))


def parse_peer_endpoint(value):
    m = re.match(r"^\[(.+)\]:(\d+)$", value or "")
    if m:
        host, port = m.group(1), int(m.group(2))
    elif value and value.rsplit(":", 1)[-1].isdigit() and ":" in value:
        host, port = value.rsplit(":", 1)
        port = int(port)
    else:
        raise CliError(EXIT_USAGE, f"非法 --peer-endpoint（需 host:port）: {value}")
    if not host or not (1 <= port <= 65535):
        raise CliError(EXIT_USAGE, f"非法 --peer-endpoint: {value}")
    return host, port


def cmd_endpoint_add(env, args):
    if args.kind != "wireguard":
        raise CliError(EXIT_USAGE, f"endpoint 只支持 wireguard，收到: {args.kind}")
    # 私钥不走 argv：只从环境变量或文件读
    if bool(args.private_key_env) == bool(args.private_key_file):
        raise CliError(EXIT_USAGE, "必须且只能给一个: --private-key-env VAR 或 --private-key-file PATH")
    if args.private_key_env:
        private_key = (os.environ.get(args.private_key_env) or "").strip()
        if not private_key:
            raise CliError(EXIT_USAGE, f"环境变量 {args.private_key_env} 为空/未设置（WireGuard 私钥）")
    else:
        p = Path(args.private_key_file)
        if not p.is_file():
            raise CliError(EXIT_NOT_FOUND, f"私钥文件不存在: {p}")
        private_key = p.read_text(encoding="utf-8").strip()
        if not private_key:
            raise CliError(EXIT_USAGE, f"私钥文件为空: {p}")
    if not args.peer_public_key:
        raise CliError(EXIT_USAGE, "缺 --peer-public-key")
    if not args.address:
        raise CliError(EXIT_USAGE, "缺 --address（如 10.0.0.2/32）")
    if not args.peer_endpoint:
        raise CliError(EXIT_USAGE, "缺 --peer-endpoint（如 1.2.3.4:51820）")
    peer_host, peer_port = parse_peer_endpoint(args.peer_endpoint)
    tag = args.tag or "wg01"
    if not TAG_RE.match(tag):
        raise CliError(EXIT_USAGE, f"非法 tag: {tag}")
    tags, _ports = used_tags_ports(env)
    if tag in tags:
        raise CliError(EXIT_CONFLICT, f"tag 已存在: {tag}")
    cfg_file = env.config_dir / f"endpoint-{tag}.json"
    if cfg_file.exists():
        raise CliError(EXIT_CONFLICT, f"目标文件已存在: {cfg_file}")
    addresses = [a.strip() for a in args.address.split(",") if a.strip()]
    allowed = [a.strip() for a in (args.allowed_ips or "0.0.0.0/0,::/0").split(",") if a.strip()]
    ep = {"type": "wireguard", "tag": tag, "mtu": int(args.mtu or 1408),
          "address": addresses, "private_key": private_key,
          "peers": [{"address": peer_host, "port": peer_port,
                     "public_key": args.peer_public_key, "allowed_ips": allowed,
                     "persistent_keepalive_interval": int(args.keepalive or 25)}]}
    if args.listen_port:
        if not (1 <= int(args.listen_port) <= 65535):
            raise CliError(EXIT_USAGE, f"非法 --listen-port: {args.listen_port}")
        ep["listen_port"] = int(args.listen_port)

    def do_write():
        write_json(cfg_file, {"endpoints": [ep]})
        return {"tag": tag, "type": "wireguard", "config_file": str(cfg_file),
                "address": addresses, "peer_endpoint": f"{peer_host}:{peer_port}",
                "peer_public_key": args.peer_public_key, "allowed_ips": allowed}

    data, svc = transact(env, do_write, no_restart=getattr(args, "no_restart", False))
    data.update(svc)
    return Result(EXIT_OK, data, f"已添加 wireguard endpoint {tag}（{cfg_file}）")


# ---------------------------------------------------------------- uninstall
# 公共分享服务是 M/SB/X 共用的基础服务: 卸载 SB 只吊销 provider=sing-box
# 的记录 (与 uninstall.sh 一致), 绝不停止/删除该服务, 也碰不到其它内核的
# 分享 —— 列表与删除接口都强制带 provider, 这里把 provider 写死, 不接受
# 环境变量/参数改写, 避免误删。直连回环管理 API, 不经任何子进程脚本。
SHARE_PROVIDER = "sing-box"
SHARE_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")


def _share_admin():
    """定位公共分享服务管理 API。返回 (base_url, admin_token, error)。

    服务未安装（无 admin.token 且无显式 SB_SHARE_* 覆盖）时返回
    (None, None, None) —— 没装过分享服务的机器卸载不应报错。
    显式覆盖却配不全/指向非回环地址时返回 error: admin token 只许
    发往本机回环，绝不外送。
    """
    # 只有显式给了服务地址/密钥文件却读不到密钥才算配置错误;
    # SB_SHARE_ETC/PORT_FILE 只是发现路径覆盖，指向空目录 = 服务未装。
    explicit = any(os.environ.get(k) for k in (
        "SB_SHARE_BASE_URL", "SB_SHARE_ADMIN_TOKEN_FILE"))
    etc = Path(os.environ.get("SB_SHARE_ETC") or "/etc/proxy-share-service")
    token = (os.environ.get("SB_SHARE_ADMIN_TOKEN") or "").strip()
    if not token:
        token_file = Path(os.environ.get("SB_SHARE_ADMIN_TOKEN_FILE")
                          or etc / "admin.token")
        try:
            token = token_file.read_text(encoding="utf-8").strip()
        except OSError:
            token = ""
    if not token:
        if explicit:
            return None, None, "已显式配置 SB_SHARE_* 但读不到分享服务 admin token"
        return None, None, None
    base = (os.environ.get("SB_SHARE_BASE_URL") or "").strip().rstrip("/")
    if not base:
        port = ""
        port_file = Path(os.environ.get("SB_SHARE_PORT_FILE")
                         or "/run/proxy-share-service/port")
        try:
            port = port_file.read_text(encoding="utf-8").strip()
        except OSError:
            pass
        if not port.isdigit():
            port = ""
            try:
                for line in (etc / "env").read_text(encoding="utf-8").splitlines():
                    if line.strip().startswith("SHARE_PORT="):
                        port = line.strip().split("=", 1)[1].strip()
            except OSError:
                pass
        base = f"http://127.0.0.1:{port if port.isdigit() else '9443'}"
    m = re.match(r"^https?://(\[[^\]]+\]|[^/:]+)(:\d+)?$", base)
    host = m.group(1).strip("[]").lower() if m else ""
    if host not in ("127.0.0.1", "::1", "localhost"):
        return None, None, f"拒绝把分享服务 admin token 发往非回环地址: {base}"
    return base, token, None


def _share_request(base, token, method, path):
    """返回 (status, parsed_json_or_None, error_or_None)。"""
    req = urllib.request.Request(
        base + path, method=method,
        headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            status = r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    except (urllib.error.URLError, OSError) as e:
        return None, None, f"连不上公共分享服务 {base}: {e}"
    try:
        return status, json.loads(raw.decode("utf-8")), None
    except (ValueError, UnicodeDecodeError):
        return status, None, None


def revoke_own_shares():
    """吊销 provider=sing-box 的全部公共分享。

    返回 {status: absent|revoked|partial|failed, revoked, failed, error}。
    已发出的链接指向即将卸载的节点，不吊销会活到过期并能拉到旧配置；
    但吊销失败不该阻止卸载本身 —— 由调用方以退出码 5 如实上报。
    """
    base, token, err = _share_admin()
    if err:
        return {"status": "failed", "revoked": 0, "failed": 0, "error": err}
    if base is None:
        return {"status": "absent", "revoked": 0, "failed": 0, "error": None}
    status, data, err = _share_request(
        base, token, "GET", f"/api/v1/shares?provider={SHARE_PROVIDER}")
    if err or status != 200 or not isinstance(data, dict) \
            or not isinstance(data.get("shares"), list):
        return {"status": "failed", "revoked": 0, "failed": 0,
                "error": err or f"列分享失败: HTTP {status}"}
    revoked = failed = 0
    first_err = None
    for rec in data["shares"]:
        tok = rec.get("token", "") if isinstance(rec, dict) else ""
        if not SHARE_TOKEN_RE.match(tok or ""):
            failed += 1
            first_err = first_err or "分享记录 token 形状非法，已跳过删除"
            continue
        st, _d, e = _share_request(
            base, token, "DELETE",
            f"/api/v1/shares/{tok}?provider={SHARE_PROVIDER}")
        if e is None and st in (200, 204, 404):  # 404 = 已不在，视为已吊销
            revoked += 1
        else:
            failed += 1
            first_err = first_err or e or f"删除分享失败: HTTP {st}"
    state = "revoked" if failed == 0 else ("partial" if revoked else "failed")
    return {"status": state, "revoked": revoked, "failed": failed,
            "error": first_err}


def _share_script(env, name, override_var):
    """定位 conf/share.sh / share_client.py：显式覆盖 > sbcli 同目录 > 安装目录。"""
    override = os.environ.get(override_var)
    candidates = [Path(override)] if override else [
        Path(__file__).resolve().parent / name,
        env.root / "conf" / name,
        env.root / "src" / "conf" / name,
    ]
    for c in candidates:
        if c.is_file():
            return c
    raise CliError(EXIT_FAIL,
                   f"找不到 {name}（试过: {', '.join(str(c) for c in candidates)}）；"
                   f"可用 {override_var} 指定")


def _share_env(env):
    return {**os.environ, "SB_ROOT": str(env.root),
            "SB_CONFIG_DIR": str(env.config_dir),
            "SB_OUT_DIR": str(env.out_dir),
            "SB_BACKUP_DIR": str(env.backup_dir),
            "SB_BIN": str(env.bin), "SB_SERVICE": env.service}


def _clean_stderr(text):
    return re.sub(r"\x1b\[[0-9;]*m", "", text or "").strip()[-1000:]


def cmd_share_create(env, args):
    """JSON 包层：复用 conf/share.sh create/create-all（不重写分享逻辑）。

    share.sh 的 stdout 只有分享 URL 一行（其余日志走 stderr），
    这里解析 URL/token 并包进 sbcli 统一信封。ttl 单位与 share.sh
    一致为小时（0=永久），max_uses 0=不限。
    """
    create_all = args.share_action == "create-all"
    tag = "all" if create_all else (getattr(args, "tag", None) or "")
    if not create_all and not TAG_RE.match(tag):
        raise CliError(EXIT_USAGE, "share create 需要 <tag>")
    max_uses = int(getattr(args, "max_uses", 1) or 0) \
        if getattr(args, "max_uses", None) is not None else 1
    ttl_hours = int(getattr(args, "ttl_hours", 24) or 0) \
        if getattr(args, "ttl_hours", None) is not None else 24
    if max_uses < 0 or ttl_hours < 0:
        raise CliError(EXIT_USAGE, "--max-uses/--ttl-hours 必须是非负整数（0=不限/永久）")
    script = _share_script(env, "share.sh", "SB_SHARE_SH")
    argv = ["bash", str(script)] + (
        ["create-all", str(max_uses), str(ttl_hours)] if create_all
        else ["create", tag, str(max_uses), str(ttl_hours)])
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=180, env=_share_env(env))
    except subprocess.TimeoutExpired:
        raise CliError(EXIT_FAIL, "share.sh 创建分享超时（180s）")
    m = re.search(r"https?://\S+/share/([0-9a-f]{32})\b", p.stdout or "")
    if p.returncode != 0 or not m:
        raise CliError(EXIT_FAIL,
                       "创建分享失败: " + (_clean_stderr(p.stderr)
                                           or (p.stdout or "").strip()[-500:]
                                           or f"share.sh exit {p.returncode}"))
    url = m.group(0)
    data = {"tag": tag, "url": url, "token": m.group(1),
            "max_uses": max_uses, "ttl_hours": ttl_hours,
            "provider": SHARE_PROVIDER}
    return Result(EXIT_OK, data, url)


def cmd_share_list(env, args):
    """JSON 包层：复用 conf/share_client.py list（provider=sing-box 隔离）。"""
    client = _share_script(env, "share_client.py", "SB_SHARE_CLIENT")
    argv = [sys.executable, str(client), "list"]
    if getattr(args, "type", None):
        argv += ["--type", args.type]
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=60, env=_share_env(env))
    except subprocess.TimeoutExpired:
        raise CliError(EXIT_FAIL, "share_client.py list 超时（60s）")
    if p.returncode != 0:
        raise CliError(EXIT_FAIL,
                       "列分享失败: " + (_clean_stderr(p.stderr)
                                         or (p.stdout or "").strip()[-500:]
                                         or f"share_client exit {p.returncode}"))
    try:
        shares = json.loads(p.stdout or "[]")
    except ValueError:
        raise CliError(EXIT_FAIL, "share_client.py list 输出不是 JSON")
    if not isinstance(shares, list):
        raise CliError(EXIT_FAIL, "share_client.py list 输出不是数组")
    data = {"shares": shares, "count": len(shares),
            "provider": SHARE_PROVIDER}
    lines = [f"{(r.get('meta') or {}).get('tag', '-')}  "
             f"{str(r.get('token', ''))[:16]}…  "
             f"uses={r.get('used_count', 0)}/{r.get('max_uses', 0) or '∞'}"
             for r in shares if isinstance(r, dict)] or ["(无分享链接)"]
    return Result(EXIT_OK, data, "\n".join(lines))


def cmd_share_revoke(env, args):
    """按 tag 吊销分享（幂等）：无记录也成功，重复调用结果一致。"""
    tag = getattr(args, "tag", None) or ""
    if not TAG_RE.match(tag):
        raise CliError(EXIT_USAGE, "share revoke 需要 <tag>")
    script = _share_script(env, "share.sh", "SB_SHARE_SH")
    try:
        p = subprocess.run(["bash", str(script), "revoke-tag", tag],
                           capture_output=True, text=True, timeout=120,
                           env=_share_env(env))
    except subprocess.TimeoutExpired:
        raise CliError(EXIT_FAIL, "share.sh revoke-tag 超时（120s）")
    if p.returncode != 0:
        raise CliError(EXIT_FAIL,
                       "吊销分享失败: " + (_clean_stderr(p.stderr)
                                            or f"share.sh exit {p.returncode}"))
    (env.out_dir / f"share_tag-{tag}.txt").unlink(missing_ok=True)
    data = {"tag": tag, "revoked": True, "provider": SHARE_PROVIDER}
    return Result(EXIT_OK, data, f"已吊销 tag={tag} 的分享（无记录时为空操作）")


def cmd_uninstall(env, args):
    if not getattr(args, "force", False):
        raise CliError(EXIT_USAGE, "uninstall 必须加 --force")
    if getattr(args, "purge", False):
        if not getattr(args, "yes", False):
            raise CliError(EXIT_USAGE, "uninstall --purge 删除 SB_ROOT，必须再加 --yes")
        root = env.root.resolve()
        if str(root) in ("/", "/root", "/home", "/etc", "/usr", "/var") or len(root.parts) < 3:
            raise CliError(EXIT_USAGE, f"拒绝 purge 过于宽泛的 SB_ROOT: {root}")
    state, _detail = service_state(env)
    stopped = False
    if state != "unavailable":
        p = systemctl(env, "stop")
        systemctl(env, "disable")
        stopped = p.returncode == 0 and wait_active(env, False, tries=10)
        if not stopped:
            log(f"警告: 服务 {env.service} 停止未确认（state={service_state(env)[0]}）")
    unit = env.unit_dir / f"{env.service}.service"
    removed_unit = False
    if unit.is_file():
        unit.unlink()
        removed_unit = True
        exe = shutil.which("systemctl")
        if exe and state != "unavailable":
            run([exe, "daemon-reload"], timeout=30)
    # 分享令牌存在公共分享服务里，删目录带不走它们: purge 之前先吊销
    # provider=sing-box 的记录（--keep-shares 显式保留，如卸载重装）。
    if getattr(args, "keep_shares", False):
        share = {"status": "kept", "revoked": 0, "failed": 0, "error": None}
    else:
        share = revoke_own_shares()
    purged = False
    if getattr(args, "purge", False):
        shutil.rmtree(env.root, ignore_errors=False)
        purged = True
    data = {"service": env.service, "service_stopped": stopped,
            "unit": str(unit), "removed_unit": removed_unit,
            "purged": purged, "root": str(env.root),
            "share_provider": SHARE_PROVIDER,
            "share_revoke_status": share["status"],
            "shares_revoked": share["revoked"],
            "shares_revoke_failed": share["failed"],
            "share_revoke_error": share["error"]}
    text = (f"已卸载服务 {env.service}（unit 删除={removed_unit}，purge={purged}，"
            f"分享吊销={share['status']} {share['revoked']} 条）")
    if share["error"] or share["failed"]:
        # 卸载已完成但仍有链接活着: 绝不假成功，退出 5 让调用方处理残留
        raise CliError(EXIT_PARTIAL,
                       f"卸载完成，但公共分享吊销未完全成功: {share['error']}",
                       data)
    return Result(EXIT_OK, data, text)


# ---------------------------------------------------------------- WARP 接入
# 只调用 warp-core CLI/JSON 契约，不实现注册/WireGuard。状态 root/warp.json，
# 拥有配置 config/00-warp.json（排序在 03-route 前，保证规则优先级）。
# 没装 warp-core 时不生成拥有配置，建节点走原出口；启用时 ensure 自动装（可关）。
# fail-open = selector[warp, warp-direct-v4] + warp-core watchdog 真查 trace
# 经 Clash API 切换（urltest 选最快不是优先级回退，不用）。
WARP_TAG = "warp"
WARP_INSTALL_URL = "https://raw.githubusercontent.com/mi1314cat/warp-core/main/install.sh"
_WARP_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


def warp_state_path(env):
    return env.root / "warp.json"


def warp_owned_path(env):
    return env.config_dir / "00-warp.json"


def warp_home(env):
    v = os.environ.get("SB_WARP_CORE_HOME", "").strip()
    return Path(v) if v else env.root / "warp-core-home"


def warp_default_state():
    return {"version": 1, "marked_nodes": [], "domains": [],
            "fail_open": True, "landing_failover": False,
            "auto_install": True, "clash_secret": "",
            "clash_port": 19091, "probe_port": 19092}


def warp_normalize_domain(raw):
    d = str(raw or "").strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = d.split("/")[0].split(":")[0].lstrip("*.").rstrip(".")
    if not _WARP_DOMAIN_RE.match(d):
        raise CliError(EXIT_CONFLICT,
                       f"域名不合法: {raw!r}（要 example.com 形式，不要 IP/通配）")
    return d


def warp_normalize_state(data):
    if data is None:
        return warp_default_state()
    if not isinstance(data, dict):
        raise CliError(EXIT_FAIL, "warp.json 损坏（不是对象），拒绝继续")
    out = warp_default_state()
    marked = data.get("marked_nodes", data.get("marked", []))
    if isinstance(marked, dict):
        marked = [k for k, v in marked.items() if v]
    if not isinstance(marked, list) or not all(isinstance(x, str) for x in marked):
        raise CliError(EXIT_FAIL, "warp.json marked_nodes 损坏，拒绝继续")
    out["marked_nodes"] = list(dict.fromkeys(marked))
    domains = data.get("domains", data.get("domain_list", []))
    if isinstance(domains, str):
        domains = [d for d in domains.split(",") if d.strip()]
    if not isinstance(domains, list):
        raise CliError(EXIT_FAIL, "warp.json domains 损坏，拒绝继续")
    out["domains"] = list(dict.fromkeys(warp_normalize_domain(d) for d in domains))
    if "fail_open" in data:
        out["fail_open"] = bool(data["fail_open"])
    elif data.get("fail_mode") in ("open", "closed"):
        out["fail_open"] = data["fail_mode"] == "open"
    out["landing_failover"] = bool(data.get("landing_failover", False))
    out["auto_install"] = bool(data.get("auto_install", True))
    out["clash_secret"] = str(data.get("clash_secret") or "")
    for k in ("clash_port", "probe_port"):
        try:
            v = int(data.get(k) or out[k])
        except (TypeError, ValueError):
            raise CliError(EXIT_FAIL, f"warp.json {k} 损坏，拒绝继续")
        if not 1 <= v <= 65535:
            raise CliError(EXIT_FAIL, f"warp.json {k} 不合法: {v}")
        out[k] = v
    # 环境覆盖（隔离测试/端口冲突时用，不写回状态）
    for k, var in (("clash_port", "SB_WARP_CLASH_PORT"),
                   ("probe_port", "SB_WARP_PROBE_PORT")):
        if os.environ.get(var):
            out[k] = int(os.environ[var])
    return out


def warp_load_state(env):
    p = warp_state_path(env)
    if not p.exists():
        return warp_normalize_state(None)
    try:
        return warp_normalize_state(json.loads(p.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as e:
        raise CliError(EXIT_FAIL, f"warp.json 损坏，拒绝继续: {p}: {e}")


def warp_save_state(env, data):
    data = warp_normalize_state(data)
    env.root.mkdir(parents=True, exist_ok=True)
    write_json(warp_state_path(env), data, 0o600)
    return data


def warp_effective_auto_install(data):
    if os.environ.get("SB_WARP_AUTO_INSTALL", "1") == "0":
        return False
    return bool(data.get("auto_install", True))


def warp_binary(env):
    v = os.environ.get("SB_WARP_CORE_BIN", "").strip()
    if v:
        p = Path(v)
        return str(p) if p.is_file() and os.access(p, os.X_OK) else None
    cand = warp_home(env) / "bin" / "warp-core"
    if cand.is_file() and os.access(cand, os.X_OK):
        return str(cand)
    return shutil.which("warp-core")


def _warp_env(env):
    e = dict(os.environ)
    e["WARP_CORE_HOME"] = str(warp_home(env))
    return e


def _warp_run(env, cmd, timeout=60, extra_env=None):
    e = _warp_env(env)
    if extra_env:
        e.update(extra_env)
    return subprocess.run([str(c) for c in cmd], capture_output=True,
                          text=True, timeout=timeout, env=e)


def warp_detect(env):
    binary = warp_binary(env)
    info = {"installed": False, "binary": binary, "version": None,
            "registered": False, "home": str(warp_home(env))}
    if not binary:
        return info
    try:
        r = _warp_run(env, [binary, "capabilities", "--json"], 30)
        doc = json.loads(r.stdout)
        if r.returncode == 0 and doc.get("ok"):
            info["installed"] = True
            info["version"] = doc.get("version") or (doc.get("data") or {}).get("version")
    except Exception:
        return info
    if info["installed"]:
        try:
            r = _warp_run(env, [binary, "status", "--json"], 30)
            doc = json.loads(r.stdout)
            info["registered"] = bool((doc.get("data") or {}).get("registered"))
        except Exception:
            info["registered"] = False
    return info


def _warp_json(env, args, timeout=60):
    binary = warp_binary(env)
    if not binary:
        raise CliError(EXIT_FAIL,
                       "warp-core 未安装：WARP 标记/域名不可用（建节点不受影响，"
                       "走原出口）。手动一键安装: "
                       f"curl -fsSL {WARP_INSTALL_URL} | bash 后重试，"
                       "或开启自动安装（sbcli warp auto-install on）")
    try:
        r = _warp_run(env, [binary, *args, "--json"], timeout)
    except (OSError, subprocess.SubprocessError) as e:
        raise CliError(EXIT_FAIL, f"warp-core 调用失败: {e}")
    try:
        doc = json.loads(r.stdout)
    except (json.JSONDecodeError, TypeError):
        doc = None
    if r.returncode != 0 or not isinstance(doc, dict) or not doc.get("ok"):
        msg = (doc or {}).get("message") or (r.stderr or r.stdout).strip()
        raise CliError(EXIT_FAIL,
                       f"warp-core {' '.join(args)} 失败: {str(msg)[:300]}")
    return doc.get("data") or {}


def warp_ensure(env):
    data = warp_load_state(env)
    info = warp_detect(env)
    installed_now = registered_now = False
    if not info["installed"]:
        if not warp_effective_auto_install(data):
            raise CliError(EXIT_FAIL,
                           "warp-core 未安装，且自动安装已关闭"
                           "（SB_WARP_AUTO_INSTALL=0 或 auto-install off）；"
                           "WARP 标记/域名不可用，建节点不受影响。手动安装: "
                           f"curl -fsSL {WARP_INSTALL_URL} | bash")
        warp_home(env).mkdir(parents=True, exist_ok=True)
        local = os.environ.get("SB_WARP_INSTALLER", "").strip()
        if local:
            if not Path(local).is_file():
                raise CliError(EXIT_FAIL, f"本地 warp-core 安装器不存在: {local}")
            cmd = ["bash", local]
        else:
            url = os.environ.get("SB_WARP_INSTALL_URL", WARP_INSTALL_URL)
            cmd = ["bash", "-c", 'set -o pipefail; curl -fsSL "$1" | bash',
                   "bash", url]
        try:
            r = _warp_run(env, cmd, 300)
        except (OSError, subprocess.SubprocessError) as e:
            raise CliError(EXIT_FAIL, f"warp-core 自动安装失败: {e}")
        if r.returncode != 0:
            raise CliError(EXIT_FAIL, "warp-core 自动安装失败: "
                           f"{(r.stderr or r.stdout).strip()[-300:]}")
        installed_now = True
        info = warp_detect(env)
        if not info["installed"]:
            raise CliError(EXIT_FAIL,
                           "warp-core 自动安装后仍检测不到，未启用 WARP")
    if not info["registered"]:
        _warp_json(env, ["register"], 180)
        registered_now = True
        info = warp_detect(env)
        if not info["registered"]:
            raise CliError(EXIT_FAIL, "warp-core 注册后仍未注册，未启用 WARP")
    return {**info, "installed_now": installed_now,
            "registered_now": registered_now,
            "auto_install": warp_effective_auto_install(data)}


def _warp_other_docs(env):
    docs = []
    owned = warp_owned_path(env).name
    if env.config_dir.is_dir():
        for f in sorted(env.config_dir.glob("*.json")):
            if f.name == owned:
                continue
            try:
                docs.append((f, read_json(f)))
            except Exception:
                continue
    return docs


def warp_landing_map(env, node_tags):
    """入站 -> 落地出站：03-route 等无条件 inbound 规则指向非 direct/block/warp。"""
    out = {}
    for _f, doc in _warp_other_docs(env):
        for rule in (doc.get("route") or {}).get("rules") or []:
            if not isinstance(rule, dict):
                continue
            tag = rule.get("outbound")
            if not tag or tag in ("direct", "block", WARP_TAG) \
                    or str(tag).startswith("warp-"):
                continue
            if set(rule) - {"inbound", "outbound", "action"}:
                continue
            for inbound in rule.get("inbound") or []:
                if inbound in node_tags and inbound not in out:
                    out[inbound] = tag
    return out


def _warp_fragment(data):
    if isinstance(data, dict) and "fragment" in data:
        return data["fragment"], data.get("notes") or [], data.get("requires") or []
    return data, [], []


def _warp_provider(env, kind, **kw):
    if kind == "outbound":
        return _warp_json(env, ["gen", "outbound", "--kernel", "sing-box",
                                "--tag", WARP_TAG, "--ip-preference", "ipv4"])
    if kind == "dns":
        return _warp_json(env, ["gen", "dns", "--kernel", "sing-box",
                                "--inbound-tag", kw.get("inbound_tag", "warp-probe"),
                                "--tag", WARP_TAG, "--ip-preference", "ipv4"])
    args = ["gen", "route", "--kernel", "sing-box",
            "--inbound-tag", kw["inbound_tag"], "--egress", kw["egress"],
            "--fail-mode", kw["fail_mode"], "--ip-preference", "ipv4",
            "--tag", WARP_TAG, "--no-landing-failover"]
    if kw.get("landing_tag"):
        args += ["--landing-tag", kw["landing_tag"]]
    if kw.get("landing_first"):
        args.append("--landing-first")
    if kw.get("domains"):
        args += ["--domains", ",".join(kw["domains"])]
    return _warp_json(env, args)


def warp_build_config(env, data, provider=None):
    """生成拥有配置 00-warp.json；无标记/域名返回 None（不调用 warp-core）。"""
    nodes, _eps, _files = scan_config(env)
    node_tags = [n["tag"] for n in nodes if n.get("tag")
                 and not str(n["tag"]).startswith("warp-")]
    marked = [m for m in data["marked_nodes"] if m in node_tags]
    domains = data["domains"]
    if not marked and not domains:
        return None, {"active": False, "marked_nodes": [], "domains": []}
    if data.get("landing_failover"):
        raise CliError(EXIT_CONFLICT,
                       "sing-box 无可靠落地优先级回退机制（urltest 选最快不是"
                       "优先级回退），落地故障自动切 WARP 不支持；"
                       "关掉 landing-failover 后落地优先仍生效")
    provider = provider or (lambda kind, **kw: _warp_provider(env, kind, **kw))
    fail_mode = "open" if data["fail_open"] else "closed"
    target = "warp-fallback" if data["fail_open"] else WARP_TAG
    landing = warp_landing_map(env, set(node_tags))
    notes, requires = [], []

    outbound_frag, n_, r_ = _warp_fragment(provider("outbound"))
    notes += n_; requires += r_
    # 代表性 route 片段：校验契约并取 selector/direct-v4 出站与域名规则形态
    rep_inbound = (marked or node_tags or ["warp-domain"])[0]
    route_frag, n_, r_ = _warp_fragment(provider(
        "route", inbound_tag=rep_inbound,
        egress="warp" if marked else "direct", fail_mode=fail_mode,
        domains=domains))
    notes += n_; requires += r_
    for inbound, tag in landing.items():
        _f, n_, r_ = _warp_fragment(provider(
            "route", inbound_tag=inbound, egress="landing",
            fail_mode=fail_mode, landing_tag=tag, landing_first=True,
            domains=domains))
        notes += n_; requires += r_
    dns_frag, n_, r_ = _warp_fragment(provider(
        "dns", inbound_tag=(marked or ["warp-probe"])[0]))
    notes += n_; requires += r_

    # 现有 DNS/clash 冲突避让：已有同名 server/clash_api 则复用或改名
    existing_dns_tags, existing_clash = set(), None
    existing_default_resolver = None
    for _f, doc in _warp_other_docs(env):
        for s in (doc.get("dns") or {}).get("servers") or []:
            if isinstance(s, dict) and s.get("tag"):
                existing_dns_tags.add(s["tag"])
        clash = (doc.get("experimental") or {}).get("clash_api") or {}
        if clash.get("external_controller"):
            existing_clash = clash
        resolver = (doc.get("route") or {}).get("default_domain_resolver")
        if resolver:
            existing_default_resolver = resolver
    warp_dns_tag = "warp-dns" if "warp-dns" not in existing_dns_tags else "warp-dns-sb"
    local_tag = "local" if "local" not in existing_dns_tags else "warp-local"

    rules = [{"action": "sniff"},
             {"inbound": ["warp-probe"], "outbound": WARP_TAG}]
    # 落地优先：同入站全部流量先走落地，遮蔽域名/标记
    for inbound in node_tags:
        if inbound in landing:
            rules.append({"inbound": [inbound], "outbound": landing[inbound]})
    if domains:
        rules.append({"domain_suffix": domains, "ip_version": 6,
                      "action": "reject"})
        rules.append({"domain_suffix": domains, "outbound": target})
    for inbound in marked:
        if inbound in landing:
            continue
        rules.append({"inbound": [inbound], "ip_version": 6,
                      "action": "reject"})
        rules.append({"inbound": [inbound], "outbound": target})

    outbounds = []
    for ob in route_frag.get("outbounds") or []:
        ob = json.loads(json.dumps(ob))
        # direct-v4 的 domain_resolver 指向 local；改名时同步
        resolver = ob.get("domain_resolver")
        if isinstance(resolver, dict) and resolver.get("server") == "local":
            resolver["server"] = local_tag
        outbounds.append(ob)

    dns_servers = []
    for s in (dns_frag.get("dns") or {}).get("servers") or []:
        s = json.loads(json.dumps(s))
        if s.get("tag") == "warp-dns":
            s["tag"] = warp_dns_tag
            s["detour"] = target  # fail-open 时 DNS 也随 selector 回退 IPv4
        elif s.get("tag") == "local":
            s["tag"] = local_tag
        dns_servers.append(s)
    dns_rules = [{"domain": ["engage.cloudflareclient.com"], "server": local_tag}]
    if marked:
        dns_rules.append({"inbound": marked, "server": warp_dns_tag})
    if domains:
        dns_rules.append({"domain_suffix": domains, "server": warp_dns_tag})

    cfg = {
        "inbounds": [{"type": "mixed", "tag": "warp-probe",
                      "listen": "127.0.0.1",
                      "listen_port": data["probe_port"]}],
        "endpoints": outbound_frag.get("endpoints") or [],
        "outbounds": outbounds,
        "dns": {"servers": dns_servers, "rules": dns_rules},
        "route": {"rules": rules},
    }
    if not existing_default_resolver:
        cfg["route"]["default_domain_resolver"] = local_tag
    clash_port, clash_secret = data["clash_port"], data.get("clash_secret") or ""
    if existing_clash:
        ctrl = str(existing_clash["external_controller"])
        clash_port = int(ctrl.rsplit(":", 1)[1]) if ":" in ctrl else clash_port
        clash_secret = str(existing_clash.get("secret") or "")
    else:
        cfg["experimental"] = {"clash_api": {
            "external_controller": f"127.0.0.1:{data['clash_port']}",
            "secret": clash_secret}}
    report = {"active": True, "marked_nodes": marked, "domains": domains,
              "landing": landing, "fail_mode": fail_mode,
              "clash_port": clash_port, "probe_port": data["probe_port"],
              "notes": list(dict.fromkeys(notes)),
              "requires": list(dict.fromkeys(requires))}
    return cfg, report


def warp_watchdog_paths(env):
    return (env.root / "warp-watchdog.pid", env.root / "warp-watchdog.log",
            env.root / "warp-watchdog-state.json")


def warp_watchdog_status(env):
    pid_file, _log, state_file = warp_watchdog_paths(env)
    running, pid = False, None
    if pid_file.is_file():
        try:
            pid = int(pid_file.read_text().strip())
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
            running = "watchdog" in cmdline
        except Exception:
            running = False
    state = {}
    if state_file.is_file():
        try:
            state = json.loads(state_file.read_text())
        except Exception:
            state = {}
    return {"running": running, "pid": pid if running else None,
            "current": state.get("current"), "healthy": state.get("healthy"),
            "switches": state.get("switches")}


def warp_watchdog_stop(env):
    pid_file, _l, _s = warp_watchdog_paths(env)
    st = warp_watchdog_status(env)
    if st["running"] and st["pid"]:
        try:
            os.kill(st["pid"], 15)
        except OSError:
            pass
    pid_file.unlink(missing_ok=True)
    return st


def warp_watchdog_sync(env, data, report):
    """active+fail_open 时确保 watchdog 在跑，否则停。返回状态。"""
    if not (report.get("active") and data.get("fail_open")):
        warp_watchdog_stop(env)
        return warp_watchdog_status(env)
    if warp_watchdog_status(env)["running"]:
        return warp_watchdog_status(env)
    binary = warp_binary(env)
    if not binary:
        raise CliError(EXIT_FAIL, "fail-open watchdog 无法启动：warp-core 未安装")
    pid_file, log_file, state_file = warp_watchdog_paths(env)
    env.root.mkdir(parents=True, exist_ok=True)
    secret = data.get("clash_secret") or ""
    # 复用已有 clash_api 时 secret 以现有配置为准
    for _f, doc in _warp_other_docs(env):
        clash = (doc.get("experimental") or {}).get("clash_api") or {}
        if clash.get("external_controller"):
            secret = str(clash.get("secret") or "")
    cmd = [binary, "watchdog",
           "--api", f"http://127.0.0.1:{report['clash_port']}",
           "--selector", "warp-fallback",
           "--probe-socks", f"127.0.0.1:{data['probe_port']}",
           "--interval", "5", "--fail-threshold", "2",
           "--recover-threshold", "2",
           "--state-file", str(state_file), "--log-file", str(log_file)]
    log_fh = open(log_file, "a", encoding="utf-8")
    proc = subprocess.Popen([str(c) for c in cmd], stdout=log_fh,
                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                            start_new_session=True,
                            env={**_warp_env(env),
                                 "WARP_WATCHDOG_API_SECRET": secret})
    pid_file.write_text(str(proc.pid), encoding="utf-8")
    os.chmod(pid_file, 0o600)
    time.sleep(0.3)
    if proc.poll() is not None:
        raise CliError(EXIT_FAIL,
                       f"fail-open watchdog 启动后退出 rc={proc.returncode}，"
                       f"见 {log_file}")
    return warp_watchdog_status(env)


def warp_status_data(env):
    data = warp_load_state(env)
    info = warp_detect(env)
    nodes, _e, _f = scan_config(env)
    tags = {n["tag"] for n in nodes if n.get("tag")}
    marked = [m for m in data["marked_nodes"] if m in tags]
    stale = [m for m in data["marked_nodes"] if m not in tags]
    warnings = []
    if not info["installed"]:
        warnings.append("warp-core 未安装：WARP 标记/域名不可用，建节点正常走原出口；"
                        "启用标记/域名时"
                        + ("将自动一键安装" if warp_effective_auto_install(data)
                           else "自动安装已关，需手动安装"))
    elif not info["registered"]:
        warnings.append("warp-core 已安装未注册：启用标记/域名时自动注册（独立账号）")
    if stale:
        warnings.append(f"标记引用了不存在的节点（已忽略）: {stale}")
    return {**info, "enabled": bool(marked or data["domains"]),
            "marked_nodes": marked, "stale_marked_nodes": stale,
            "domains": data["domains"], "fail_open": data["fail_open"],
            "landing_failover": data["landing_failover"],
            "landing_failover_supported": False,
            "auto_install": warp_effective_auto_install(data),
            "watchdog": warp_watchdog_status(env), "warnings": warnings}


def _warp_apply(env, mutator, ensure_needed=False, no_restart=False):
    if ensure_needed:
        warp_ensure(env)
    state_file, owned = warp_state_path(env), warp_owned_path(env)

    def do_write():
        data = warp_load_state(env)
        result = mutator(data)
        if (data["marked_nodes"] or data["domains"]) \
                and not data.get("clash_secret"):
            data["clash_secret"] = secrets.token_urlsafe(24)
        data = warp_save_state(env, data)
        cfg, report = warp_build_config(env, data)
        if cfg is None:
            owned.unlink(missing_ok=True)
        else:
            write_json(owned, cfg, 0o600)
        return data, report, result

    (data, report, result), svc = transact(
        env, do_write, extra_paths=[state_file], no_restart=no_restart)
    watchdog = warp_watchdog_sync(env, data, report)
    out = {"warp": warp_status_data(env), "report": report,
           "watchdog": watchdog, **svc}
    if isinstance(result, dict):
        out.update(result)
    return out


def cmd_warp(env, args):
    action = args.warp_action
    no_restart = bool(getattr(args, "no_restart", False))
    if action == "status":
        data = warp_status_data(env)
        text = (f"installed={data['installed']} registered={data['registered']} "
                f"enabled={data['enabled']} marked={data['marked_nodes']} "
                f"domains={data['domains']} fail_open={data['fail_open']} "
                f"watchdog_running={data['watchdog']['running']}")
        if data["warnings"]:
            text += "\n" + "\n".join(data["warnings"])
        return Result(EXIT_OK, data, text)
    if action == "ensure":
        data = warp_ensure(env)
        return Result(EXIT_OK, data,
                      f"warp-core {data.get('version')} 已安装已注册"
                      f"（home={data['home']}）")
    if action == "mark":
        tag, on = args.tag, args.on_off == "on"
        if on and not find_node(env, tag):
            raise CliError(EXIT_NOT_FOUND, f"节点不存在: {tag}")

        def mutate(data):
            if on and tag not in data["marked_nodes"]:
                data["marked_nodes"].append(tag)
            if not on:
                data["marked_nodes"] = [m for m in data["marked_nodes"] if m != tag]
            return {"node": tag, "marked": on}
        out = _warp_apply(env, mutate, ensure_needed=on, no_restart=no_restart)
        return Result(EXIT_OK, out, f"节点 {tag} WARP 标记 {'开' if on else '关'}")
    if action == "domain":
        sub = args.domain_action
        if sub == "list":
            domains = warp_load_state(env)["domains"]
            return Result(EXIT_OK, {"domains": domains},
                          "域名名单: " + (", ".join(domains) or "（空）"))
        domain = warp_normalize_domain(args.domain)
        if sub == "add":
            def mutate(data):
                if domain not in data["domains"]:
                    data["domains"].append(domain)
                return {"domain": domain, "domains": list(data["domains"])}
            out = _warp_apply(env, mutate, ensure_needed=True,
                              no_restart=no_restart)
            return Result(EXIT_OK, out, f"域名 {domain} 已加入 WARP 名单")
        if sub == "remove":
            def mutate(data):
                if domain not in data["domains"]:
                    raise CliError(EXIT_NOT_FOUND, f"域名不在名单中: {domain}")
                data["domains"] = [d for d in data["domains"] if d != domain]
                return {"domain": domain, "domains": list(data["domains"])}
            out = _warp_apply(env, mutate, no_restart=no_restart)
            return Result(EXIT_OK, out, f"域名 {domain} 已移出 WARP 名单")
        raise CliError(EXIT_USAGE, "warp domain 需要 add|remove|list")
    if action in ("fail-open", "landing-failover", "auto-install"):
        on = args.on_off == "on"
        if action == "landing-failover" and on:
            raise CliError(EXIT_CONFLICT,
                           "sing-box 无可靠落地优先级回退机制（urltest 选最快不是"
                           "优先级回退），落地故障自动切 WARP 不支持；"
                           "落地优先本身仍生效，落地坏时该入站不通不泄漏")
        key = {"fail-open": "fail_open", "landing-failover": "landing_failover",
               "auto-install": "auto_install"}[action]
        if action == "auto-install":
            data = warp_load_state(env)
            data[key] = on
            warp_save_state(env, data)
            return Result(EXIT_OK, {"warp": warp_status_data(env)},
                          f"自动安装 {'开' if on else '关'}")
        def mutate(data):
            data[key] = on
            return {key: on}
        out = _warp_apply(env, mutate, no_restart=no_restart)
        return Result(EXIT_OK, out, f"{action} {'开' if on else '关'}")
    if action == "cleanup":
        before = warp_load_state(env)
        def mutate(data):
            data["marked_nodes"] = []
            data["domains"] = []
            return {"removed_marked_nodes": before["marked_nodes"],
                    "removed_domains": before["domains"]}
        out = _warp_apply(env, mutate, no_restart=no_restart)
        return Result(EXIT_OK, out,
                      "WARP 引用已清理，节点回原出口；现在可安全卸载 warp-core")
    if action == "uninstall-check":
        st = warp_status_data(env)
        refs = {"marked_nodes": st["marked_nodes"], "domains": st["domains"]}
        can = not (refs["marked_nodes"] or refs["domains"])
        data = {"can_uninstall": can, "references": refs,
                "installed": st["installed"], "registered": st["registered"],
                "home": st["home"],
                "hint": ("无引用，可安全卸载 warp-core" if can else
                         "先 sbcli warp cleanup 清理引用回直连，再卸载 warp-core")}
        if not can:
            raise CliError(EXIT_FAIL, data["hint"], data)
        return Result(EXIT_OK, data, data["hint"])
    if action == "watchdog":
        sub = args.watchdog_action
        if sub == "status":
            data = warp_watchdog_status(env)
            return Result(EXIT_OK, data, f"watchdog running={data['running']} "
                          f"current={data['current']} healthy={data['healthy']}")
        if sub == "stop":
            warp_watchdog_stop(env)
            return Result(EXIT_OK, warp_watchdog_status(env), "watchdog 已停")
        if sub == "start":
            data = warp_load_state(env)
            cfg, report = warp_build_config(env, data)
            if cfg is None or not data["fail_open"]:
                raise CliError(EXIT_CONFLICT,
                               "WARP 未启用或 fail-open 已关，watchdog 不需要运行")
            return Result(EXIT_OK, warp_watchdog_sync(env, data, report),
                          "watchdog 已启动")
        raise CliError(EXIT_USAGE, "warp watchdog 需要 status|start|stop")
    if action == "menu":
        return warp_menu(env)
    raise CliError(EXIT_USAGE,
                   "warp 需要 status|ensure|mark|domain|fail-open|"
                   "landing-failover|auto-install|cleanup|uninstall-check|watchdog|menu")


def warp_menu(env):
    """终端 WARP 子菜单；EOF/0 返回，未知选择明确提示不崩。"""
    while True:
        st = warp_status_data(env)
        print("\nWARP 管理（warp-core 可选增强）")
        print(f" 已安装={st['installed']} 已注册={st['registered']} "
              f"启用={st['enabled']} 标记={st['marked_nodes']} "
              f"域名={st['domains']} fail-open={st['fail_open']} "
              f"自动安装={st['auto_install']} "
              f"watchdog={st['watchdog']['running']}")
        for w in st["warnings"]:
            print(f" 提示: {w}")
        print(" 1 状态  2 标记节点  3 取消标记  4 添加域名  5 删除域名")
        print(" 6 fail-open 开关  7 自动安装开关  8 卸载检查  9 清理引用  0 返回")
        try:
            choice = input("请选择: ").strip()
        except EOFError:
            print()
            return Result(EXIT_OK, {"menu": "exit"}, "")
        try:
            if choice in ("0", "q", "exit"):
                return Result(EXIT_OK, {"menu": "exit"}, "")
            elif choice == "1":
                print(json.dumps(st, ensure_ascii=False, indent=2))
            elif choice in ("2", "3"):
                tag = input("节点 tag: ").strip()
                args = argparse.Namespace(warp_action="mark", tag=tag,
                                          on_off="on" if choice == "2" else "off",
                                          no_restart=False)
                print(cmd_warp(env, args).text)
            elif choice in ("4", "5"):
                domain = input("域名: ").strip()
                args = argparse.Namespace(
                    warp_action="domain",
                    domain_action="add" if choice == "4" else "remove",
                    domain=domain, no_restart=False)
                print(cmd_warp(env, args).text)
            elif choice in ("6", "7"):
                cur = st["fail_open"] if choice == "6" else st["auto_install"]
                args = argparse.Namespace(
                    warp_action="fail-open" if choice == "6" else "auto-install",
                    on_off="off" if cur else "on", no_restart=False)
                print(cmd_warp(env, args).text)
            elif choice == "8":
                args = argparse.Namespace(warp_action="uninstall-check")
                print(cmd_warp(env, args).text)
            elif choice == "9":
                if input("确认清理全部 WARP 引用回直连? [y/N]: ").strip().lower() == "y":
                    args = argparse.Namespace(warp_action="cleanup",
                                              no_restart=False)
                    print(cmd_warp(env, args).text)
                else:
                    print("已取消")
            else:
                print(f"无效选项 {choice}")
        except CliError as e:
            print(f"错误（code={e.code}）: {e.message}")


def warp_prune_deleted_node(env, tag):
    """删节点事务内调用：摘标记并同步拥有配置（不依赖 warp-core 在线生成）。"""
    if not warp_state_path(env).exists():
        return
    data = warp_load_state(env)
    if tag not in data["marked_nodes"]:
        return
    data["marked_nodes"] = [m for m in data["marked_nodes"] if m != tag]
    warp_save_state(env, data)
    owned = warp_owned_path(env)
    if not data["marked_nodes"] and not data["domains"]:
        owned.unlink(missing_ok=True)
        return
    if owned.is_file():
        try:
            cfg = read_json(owned)
        except Exception:
            return
        for rule in (cfg.get("route") or {}).get("rules") or []:
            if isinstance(rule.get("inbound"), list):
                rule["inbound"] = [i for i in rule["inbound"] if i != tag]
        cfg["route"]["rules"] = [
            r for r in cfg["route"]["rules"]
            if not (isinstance(r.get("inbound"), list) and not r["inbound"])]
        for rule in (cfg.get("dns") or {}).get("rules") or []:
            if isinstance(rule.get("inbound"), list):
                rule["inbound"] = [i for i in rule["inbound"] if i != tag]
        cfg["dns"]["rules"] = [
            r for r in cfg.get("dns", {}).get("rules", [])
            if not (isinstance(r.get("inbound"), list) and not r["inbound"])]
        write_json(owned, cfg, 0o600)



# ---------------------------------------------------------------- feeder
# 转化器托管接口：供无 WireGuard 出站的内核项目（如 HY2）调用。
# 配置内容（socks 入站/WG endpoint/selector/IPv6 护栏）由调用方生成，
# SB 只负责二进制、sing-box check 校验与独立进程/systemd 单元托管。
# 每个调用方一份：$SB_ROOT/feeder/<name>/（config 副本 0600 + meta + pid/log），
# 单元名 sb-feeder-<name>，只动自己那份，不碰 SB 节点服务。
# SB_FEEDER_MODE=systemd|process 可强制模式；默认有真 systemd 用 systemd，
# 否则进程模式（隔离/无 systemd 环境）。

def feeder_dir(env, name):
    return env.root / "feeder" / name


def feeder_unit(name):
    return f"sb-feeder-{name}"


def feeder_mode(env):
    m = (os.environ.get("SB_FEEDER_MODE") or "").strip().lower()
    if m in ("systemd", "process"):
        return m
    if shutil.which("systemctl") and Path("/run/systemd/system").is_dir():
        return "systemd"
    return "process"


def feeder_check_name(name):
    if not name or not TAG_RE.match(name):
        raise CliError(EXIT_USAGE, f"非法 feeder 名称: {name}（字母数字开头，含 ._-）")
    return name


def feeder_ensure(env, install=True):
    """确保 sing-box 二进制可用，返回 {bin, version, installed}。"""
    if env.bin.is_file() and os.access(env.bin, os.X_OK):
        version, _ = kernel_version(env)
        return {"bin": str(env.bin), "version": version, "installed": False}
    if not install:
        raise CliError(EXIT_NOT_FOUND,
                       f"sing-box 二进制不存在: {env.bin}（feeder ensure 不带 --no-install 可自动安装）",
                       {"bin": str(env.bin), "version": None, "installed": False})
    data = kernel_install(env)
    return {"bin": str(env.bin), "version": data.get("version"), "installed": True}


def feeder_check_config(env, config_path):
    """校验调用方 feeder 配置：JSON 合法 + sing-box check -c。返回 data。"""
    p = Path(config_path)
    if not p.is_file():
        raise CliError(EXIT_NOT_FOUND, f"feeder 配置不存在: {p}")
    try:
        cfg = read_json(p)
    except Exception as e:
        raise CliError(EXIT_CONFLICT, f"feeder 配置 JSON 非法: {p}: {e}",
                       {"ok": False, "config": str(p)})
    if not isinstance(cfg, dict):
        raise CliError(EXIT_CONFLICT, f"feeder 配置不是 JSON 对象: {p}",
                       {"ok": False, "config": str(p)})
    if not (env.bin.is_file() and os.access(env.bin, os.X_OK)):
        raise CliError(EXIT_NOT_FOUND,
                       f"sing-box 二进制不存在，无法校验: {env.bin}（先 feeder ensure）",
                       {"ok": False, "config": str(p)})
    r = run([env.bin, "check", "-c", p], timeout=60)
    out = ((r.stdout or "") + (r.stderr or "")).strip()
    ports = [i.get("listen_port") for i in cfg.get("inbounds") or []
             if isinstance(i, dict) and i.get("listen_port")]
    data = {"ok": r.returncode == 0, "config": str(p), "output": out,
            "inbound_ports": ports}
    if r.returncode != 0:
        raise CliError(EXIT_CONFLICT, f"sing-box check 失败: {out[-2000:]}", data)
    return data


def _feeder_pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError):
        return False


def feeder_status_data(env, name):
    d = feeder_dir(env, name)
    meta = {}
    if (d / "meta.json").is_file():
        try:
            meta = read_json(d / "meta.json")
        except Exception:
            meta = {}
    mode = meta.get("mode") or feeder_mode(env)
    pid = None
    if (d / "pid").is_file():
        try:
            pid = int((d / "pid").read_text().strip())
        except ValueError:
            pid = None
    if mode == "systemd" and shutil.which("systemctl"):
        r = run(["systemctl", "is-active", feeder_unit(name)], timeout=15)
        state = (r.stdout or "").strip().splitlines()[0] if (r.stdout or "").strip() else "unknown"
        active = state == "active"
    else:
        active = _feeder_pid_alive(pid)
        state = "active" if active else "inactive"
    return {"name": name, "mode": mode, "unit": feeder_unit(name),
            "state": state, "active": active, "pid": pid,
            "config": str(d / "config.json") if (d / "config.json").is_file() else None,
            "source_config": meta.get("source_config"),
            "inbound_ports": meta.get("inbound_ports") or [],
            "bin": str(env.bin), "updated_at": meta.get("updated_at")}


def _feeder_write_unit(env, name):
    d = feeder_dir(env, name)
    unit = feeder_unit(name)
    content = (
        "[Unit]\n"
        f"Description=sing-box feeder ({name}, managed by sbcli)\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={env.bin} run -c {d / 'config.json'}\n"
        "Restart=on-failure\n"
        "RestartSec=3\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n")
    env.unit_dir.mkdir(parents=True, exist_ok=True)
    (env.unit_dir / f"{unit}.service").write_text(content, encoding="utf-8")
    run(["systemctl", "daemon-reload"], timeout=30)


def _feeder_start(env, name):
    d = feeder_dir(env, name)
    mode = feeder_mode(env)
    if mode == "systemd":
        _feeder_write_unit(env, name)
        r = run(["systemctl", "restart", feeder_unit(name)], timeout=60)
        if r.returncode != 0:
            raise CliError(EXIT_FAIL,
                           f"feeder {name} systemd 启动失败: {(r.stderr or '').strip()}",
                           feeder_status_data(env, name))
        for _ in range(25):
            if feeder_status_data(env, name)["active"]:
                return mode
            time.sleep(0.2)
        raise CliError(EXIT_FAIL, f"feeder {name} 启动后未 active（查 journalctl -u {feeder_unit(name)}）",
                       feeder_status_data(env, name))
    # 进程模式：停旧起新，pidfile + 日志
    _feeder_stop_process(env, name)
    logf = open(d / "feeder.log", "ab")
    try:
        proc = subprocess.Popen([str(env.bin), "run", "-c", str(d / "config.json")],
                                stdout=logf, stderr=logf, stdin=subprocess.DEVNULL,
                                start_new_session=True)
    finally:
        logf.close()
    (d / "pid").write_text(str(proc.pid), encoding="utf-8")
    time.sleep(0.5)
    if proc.poll() is not None:
        tail = ""
        try:
            tail = (d / "feeder.log").read_text(errors="replace")[-1000:]
        except OSError:
            pass
        raise CliError(EXIT_FAIL, f"feeder {name} 进程启动即退出 rc={proc.returncode}: {tail}",
                       feeder_status_data(env, name))
    return mode


def _feeder_stop_process(env, name):
    d = feeder_dir(env, name)
    pid = None
    if (d / "pid").is_file():
        try:
            pid = int((d / "pid").read_text().strip())
        except ValueError:
            pid = None
    if _feeder_pid_alive(pid):
        try:
            os.kill(int(pid), 15)
        except OSError:
            pass
        for _ in range(25):
            if not _feeder_pid_alive(pid):
                break
            time.sleep(0.2)
        if _feeder_pid_alive(pid):
            try:
                os.kill(int(pid), 9)
            except OSError:
                pass
    (d / "pid").unlink(missing_ok=True)


def cmd_feeder(env, args):
    action = args.feeder_action
    if action == "ensure":
        data = feeder_ensure(env, install=not getattr(args, "no_install", False))
        return Result(EXIT_OK, data,
                      f"feeder 二进制可用: {data['bin']} version={data['version']}"
                      + ("（本次新装）" if data["installed"] else ""))
    if action == "check":
        data = feeder_check_config(env, args.config)
        return Result(EXIT_OK, data, f"feeder 配置校验通过: {data['config']}")
    if action == "run":
        name = feeder_check_name(args.name)
        feeder_ensure(env, install=not getattr(args, "no_install", False))
        chk = feeder_check_config(env, args.config)  # 起前强制 check，失败不落盘不假成功
        d = feeder_dir(env, name)
        d.mkdir(parents=True, exist_ok=True)
        cfg = read_json(Path(args.config))
        write_json(d / "config.json", cfg, 0o600)
        mode = feeder_mode(env)
        write_json(d / "meta.json",
                   {"name": name, "mode": mode, "source_config": str(Path(args.config)),
                    "inbound_ports": chk["inbound_ports"], "updated_at": now_iso()}, 0o600)
        _feeder_start(env, name)
        data = feeder_status_data(env, name)
        return Result(EXIT_OK, data, f"feeder {name} 已运行（{data['mode']}，state={data['state']}）")
    if action == "status":
        if getattr(args, "name", None):
            name = feeder_check_name(args.name)
            if not feeder_dir(env, name).is_dir():
                raise CliError(EXIT_NOT_FOUND, f"feeder 不存在: {name}（先 feeder run）")
            data = feeder_status_data(env, name)
            return Result(EXIT_OK, data,
                          f"feeder {name} state={data['state']} mode={data['mode']}")
        base = env.root / "feeder"
        names = sorted(p.name for p in base.iterdir() if p.is_dir()) if base.is_dir() else []
        items = [feeder_status_data(env, n) for n in names]
        return Result(EXIT_OK, {"feeders": items, "count": len(items)},
                      "\n".join(f"{i['name']}\t{i['state']}\t{i['mode']}" for i in items) or "(无 feeder)")
    if action in ("stop", "restart"):
        name = feeder_check_name(args.name)
        if not feeder_dir(env, name).is_dir():
            raise CliError(EXIT_NOT_FOUND, f"feeder 不存在: {name}")
        meta_mode = feeder_status_data(env, name)["mode"]
        if action == "stop":
            if meta_mode == "systemd" and shutil.which("systemctl"):
                run(["systemctl", "stop", feeder_unit(name)], timeout=60)
            else:
                _feeder_stop_process(env, name)
            data = feeder_status_data(env, name)
            return Result(EXIT_OK, data, f"feeder {name} 已停止（state={data['state']}）")
        # restart：先 check 现有配置再重启，坏配置不重启假成功
        feeder_check_config(env, feeder_dir(env, name) / "config.json")
        _feeder_start(env, name)
        data = feeder_status_data(env, name)
        return Result(EXIT_OK, data, f"feeder {name} 已重启（state={data['state']}）")
    raise CliError(EXIT_USAGE, "feeder 需要子命令 ensure|run|status|stop|restart|check")


# ---------------------------------------------------------------- CLI parsing / main
class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CliError(EXIT_USAGE, f"用法错误: {message}（--help 查看用法）")


def add_yes_json(p):
    # 子命令后也允许 --yes/--json；SUPPRESS 保证不覆盖全局值
    p.add_argument("--yes", action="store_true", default=argparse.SUPPRESS,
                   help="确认破坏性操作")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                   help="JSON 输出（建议放在子命令前）")


def build_parser():
    parser = Parser(prog="sbcli.py", description="sing-box 服务端非交互 CLI（见文件头说明）")
    parser.add_argument("--json", action="store_true", help="stdout 输出 {ok,code,data,error}")
    parser.add_argument("--yes", action="store_true", help="确认破坏性操作")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    sp = sub.add_parser("status", help="服务/内核/节点总状态（服务未 active 退出 1）")
    add_yes_json(sp)
    sp = sub.add_parser("capabilities", help="机器接口能力表（含 share/set-endpoint）")
    add_yes_json(sp)

    p = sub.add_parser("service", help="systemd 服务管理")
    p.add_argument("action", choices=["status", "start", "stop", "restart"],
                   help="status 查看 / start 启动 / stop 停止 / restart 重启")
    add_yes_json(p)

    p = sub.add_parser("node", help="节点管理")
    nsub = p.add_subparsers(dest="node_action", metavar="ACTION")
    sp = nsub.add_parser("list", help="列出节点")
    add_yes_json(sp)
    sp = nsub.add_parser("show", help="查看节点")
    sp.add_argument("tag")
    add_yes_json(sp)
    sp = nsub.add_parser("del", help="删除节点（需 --yes）")
    sp.add_argument("tag")
    sp.add_argument("--no-restart", action="store_true")
    add_yes_json(sp)
    sp = nsub.add_parser("add", help="添加节点")
    sp.add_argument("proto", choices=sorted(PROTOCOLS))
    sp.add_argument("--port", type=int)
    sp.add_argument("--listen")
    sp.add_argument("--tag")
    sp.add_argument("--server", help="客户端配置里的服务器地址")
    sp.add_argument("--domain", help="域名（同时作 SNI/默认 server）")
    sp.add_argument("--sni")
    sp.add_argument("--cert")
    sp.add_argument("--key")
    sp.add_argument("--self-signed", action="store_true",
                    help="自签证书（TLS 协议无 --cert 时默认自签）")
    sp.add_argument("--uuid")
    sp.add_argument("--password")
    sp.add_argument("--username")
    sp.add_argument("--transport", choices=["ws", "grpc", "http", "httpupgrade", "tcp"],
                    default="tcp")
    sp.add_argument("--path")
    sp.add_argument("--service-name")
    sp.add_argument("--flow", help="如 xtls-rprx-vision（reality 默认）")
    sp.add_argument("--method", help="shadowsocks 加密方法")
    sp.add_argument("--congestion", choices=["bbr", "cubic", "reno", "new_reno"],
                    help="tuic 拥塞控制")
    sp.add_argument("--obfs-password", help="hysteria2 obfs 密码")
    sp.add_argument("--obfs-type", choices=["salamander", "gecko"],
                    help="hysteria2 obfs 类型（gecko 需 sing-box 1.14+）")
    sp.add_argument("--up-mbps", type=int)
    sp.add_argument("--down-mbps", type=int)
    sp.add_argument("--version", type=int, choices=[5, 6], help="snell 服务端版本")
    sp.add_argument("--psk", help="snell PSK")
    sp.add_argument("--masquerade", help="hysteria2 masquerade URL（如 https://example.com）")
    sp.add_argument("--bbr-profile", choices=["conservative", "standard", "aggressive"],
                    help="hysteria2 BBR profile（1.14+）")
    sp.add_argument("--disable-chrome-parrot", action="store_true",
                    help="hysteria2 客户端禁用 Chrome QUIC 指纹 parrot（1.14+）")
    sp.add_argument("--no-restart", action="store_true", help="写配置但不重启服务")
    add_yes_json(sp)
    sp = nsub.add_parser("set-endpoint",
                         help="改客户端端点到隧道域名（Argo attach；只改产物不改监听）")
    sp.add_argument("tag", nargs="?", help="节点 tag（或用 --name）")
    sp.add_argument("--name", help="节点 tag（Argo 契约参数名）")
    sp.add_argument("--server", required=True, help="隧道域名")
    sp.add_argument("--sni", help="SNI（缺省同 --server）")
    sp.add_argument("--port", type=int, default=443, help="客户端端口（默认 443）")
    add_yes_json(sp)

    p = sub.add_parser("share", help="公共分享链接（包 conf/share.sh，JSON 输出）")
    ssub = p.add_subparsers(dest="share_action", metavar="ACTION")
    sp = ssub.add_parser("create", help="为单节点建分享链接")
    sp.add_argument("tag")
    sp.add_argument("--max-uses", type=int, default=1, help="0=不限（默认 1）")
    sp.add_argument("--ttl-hours", type=int, default=24, help="小时，0=永久（默认 24）")
    add_yes_json(sp)
    sp = ssub.add_parser("create-all", help="全部节点一个分享链接")
    sp.add_argument("--max-uses", type=int, default=1, help="0=不限（默认 1）")
    sp.add_argument("--ttl-hours", type=int, default=24, help="小时，0=永久（默认 24）")
    add_yes_json(sp)
    sp = ssub.add_parser("list", help="列出 provider=sing-box 的分享")
    sp.add_argument("--type", help="按 type 过滤（node/config）")
    add_yes_json(sp)
    sp = ssub.add_parser("revoke", help="按 tag 吊销分享（幂等）")
    sp.add_argument("tag")
    add_yes_json(sp)

    p = sub.add_parser("batch", help="批量生成")
    bsub = p.add_subparsers(dest="batch_action", metavar="ACTION")
    sp = bsub.add_parser("list", help="协议元数据（exposure/risk/recommended）")
    add_yes_json(sp)
    sp = bsub.add_parser("add", help="批量添加（默认 --recommended）")
    sp.add_argument("--select", help="逗号分隔协议，如 reality,hysteria2")
    sp.add_argument("--recommended", action="store_true",
                    help=f"推荐集: {','.join(RECOMMENDED)}（默认）")
    sp.add_argument("--all", action="store_true", help="全部 11 协议（需 --yes）")
    sp.add_argument("--dry-run", action="store_true", help="只预览计划端口，不写盘")
    sp.add_argument("--port-start", type=int)
    sp.add_argument("--server")
    sp.add_argument("--listen")
    sp.add_argument("--domain")
    sp.add_argument("--cert")
    sp.add_argument("--key")
    sp.add_argument("--self-signed", action="store_true")
    sp.add_argument("--no-restart", action="store_true")
    add_yes_json(sp)

    p = sub.add_parser("kernel", help="sing-box 内核管理")
    ksub = p.add_subparsers(dest="kernel_action", metavar="ACTION")
    sp = ksub.add_parser("status", help="内核版本与路径")
    add_yes_json(sp)
    sp = ksub.add_parser("install", help="安装指定/最新版（官方 GitHub release）")
    sp.add_argument("--version", help="如 1.14.2（缺省最新）")
    add_yes_json(sp)
    sp = ksub.add_parser("update", help="更新到最新版")
    add_yes_json(sp)
    sp = ksub.add_parser("rollback", help="回滚到 backup/kernel-prev")
    add_yes_json(sp)

    p = sub.add_parser("config", help="配置校验/备份/恢复")
    csub = p.add_subparsers(dest="config_action", metavar="ACTION")
    sp = csub.add_parser("check", help="校验全部配置片段")
    add_yes_json(sp)
    sp = csub.add_parser("backup", help="备份配置到 SB_BACKUP_DIR")
    sp.add_argument("--name")
    add_yes_json(sp)
    sp = csub.add_parser("restore", help="恢复备份（需 --yes）")
    sp.add_argument("name", help="SB_BACKUP_DIR 下的备份名或路径")
    sp.add_argument("--no-restart", action="store_true")
    add_yes_json(sp)

    p = sub.add_parser("endpoint", help="endpoint 管理（wireguard）")
    esub = p.add_subparsers(dest="endpoint_action", metavar="ACTION")
    sp = esub.add_parser("list", help="列出 endpoint")
    add_yes_json(sp)
    sp = esub.add_parser("add", help="添加 endpoint（wireguard）")
    sp.add_argument("kind", choices=["wireguard"])
    sp.add_argument("--tag")
    sp.add_argument("--private-key-env", metavar="VAR",
                    help="从环境变量 VAR 读私钥（密钥不走 argv）")
    sp.add_argument("--private-key-file", metavar="PATH", help="从文件读私钥")
    sp.add_argument("--peer-public-key")
    sp.add_argument("--address", help="本端地址，逗号分隔，如 10.0.0.2/32")
    sp.add_argument("--peer-endpoint", help="对端 host:port")
    sp.add_argument("--allowed-ips", help="逗号分隔，默认 0.0.0.0/0,::/0")
    sp.add_argument("--listen-port", type=int)
    sp.add_argument("--mtu", type=int)
    sp.add_argument("--keepalive", type=int)
    sp.add_argument("--no-restart", action="store_true")
    add_yes_json(sp)

    p = sub.add_parser("warp", help="WARP 接入（warp-core 可选增强）")
    wsub = p.add_subparsers(dest="warp_action", metavar="ACTION")
    for _name, _help in (("status", "WARP 状态（未安装明确提示）"),
                         ("ensure", "确保 warp-core 已安装已注册（独立账号）"),
                         ("cleanup", "清理全部 WARP 引用回直连"),
                         ("uninstall-check", "卸载 warp-core 前引用检查"),
                         ("menu", "终端 WARP 子菜单")):
        sp = wsub.add_parser(_name, help=_help)
        sp.add_argument("--no-restart", action="store_true")
        add_yes_json(sp)
    sp = wsub.add_parser("mark", help="节点 WARP 标记 on/off")
    sp.add_argument("tag"); sp.add_argument("on_off", choices=["on", "off"])
    sp.add_argument("--no-restart", action="store_true"); add_yes_json(sp)
    sp = wsub.add_parser("domain", help="域名名单 add/remove/list")
    sp.add_argument("domain_action", choices=["add", "remove", "list"])
    sp.add_argument("domain", nargs="?")
    sp.add_argument("--no-restart", action="store_true"); add_yes_json(sp)
    for _name in ("fail-open", "landing-failover", "auto-install"):
        sp = wsub.add_parser(_name, help=f"{_name} on/off")
        sp.add_argument("on_off", choices=["on", "off"])
        sp.add_argument("--no-restart", action="store_true"); add_yes_json(sp)
    sp = wsub.add_parser("watchdog", help="fail-open watchdog status/start/stop")
    sp.add_argument("watchdog_action", choices=["status", "start", "stop"])
    add_yes_json(sp)

    p = sub.add_parser("feeder", help="转化器托管（供 HY2 等无 WG 出站内核调用）")
    fsub = p.add_subparsers(dest="feeder_action", metavar="ACTION")
    sp = fsub.add_parser("ensure", help="确保 sing-box 二进制可用")
    sp.add_argument("--no-install", action="store_true", help="缺失只报错不自动安装")
    add_yes_json(sp)
    sp = fsub.add_parser("run", help="以调用方配置起独立 feeder（起前强制 check）")
    sp.add_argument("--config", required=True, help="调用方生成的 feeder 配置文件")
    sp.add_argument("--name", required=True, help="调用方标识，如 hy2")
    sp.add_argument("--no-install", action="store_true")
    add_yes_json(sp)
    sp = fsub.add_parser("check", help="只校验 feeder 配置")
    sp.add_argument("--config", required=True)
    add_yes_json(sp)
    sp = fsub.add_parser("status", help="feeder 状态（不带 --name 列全部）")
    sp.add_argument("--name")
    add_yes_json(sp)
    for _n in ("stop", "restart"):
        sp = fsub.add_parser(_n, help=f"feeder {_n}")
        sp.add_argument("--name", required=True)
        add_yes_json(sp)

    p = sub.add_parser("uninstall", help="停服务删 unit 并吊销 provider=sing-box 公共分享"
                                         "（需 --force；--purge 删 SB_ROOT 需 --yes）")
    p.add_argument("--force", action="store_true")
    p.add_argument("--purge", action="store_true")
    p.add_argument("--keep-shares", action="store_true",
                   help="保留公共分享链接不吊销（如卸载重装）")
    add_yes_json(p)
    return parser


def dispatch(env, args):
    cmd = args.command
    if cmd == "status":
        return cmd_status(env, args)
    if cmd == "capabilities":
        return cmd_capabilities(env, args)
    if cmd == "share":
        if args.share_action in ("create", "create-all"):
            return cmd_share_create(env, args)
        if args.share_action == "list":
            return cmd_share_list(env, args)
        if args.share_action == "revoke":
            return cmd_share_revoke(env, args)
        raise CliError(EXIT_USAGE, "share 需要子命令 create|create-all|list|revoke")
    if cmd == "service":
        return cmd_service(env, args)
    if cmd == "node":
        if args.node_action == "list":
            return cmd_node_list(env, args)
        if args.node_action == "show":
            return cmd_node_show(env, args)
        if args.node_action == "del":
            return cmd_node_del(env, args)
        if args.node_action == "add":
            return cmd_node_add(env, args)
        if args.node_action == "set-endpoint":
            return cmd_node_set_endpoint(env, args)
        raise CliError(EXIT_USAGE, "node 需要子命令 list|show|del|add|set-endpoint")
    if cmd == "batch":
        if args.batch_action == "list":
            return cmd_batch_list(env, args)
        if args.batch_action == "add":
            return cmd_batch_add(env, args)
        raise CliError(EXIT_USAGE, "batch 需要子命令 list|add")
    if cmd == "kernel":
        if not args.kernel_action:
            raise CliError(EXIT_USAGE, "kernel 需要子命令 status|install|update|rollback")
        args.action = args.kernel_action
        return cmd_kernel(env, args)
    if cmd == "config":
        if not args.config_action:
            raise CliError(EXIT_USAGE, "config 需要子命令 check|backup|restore")
        args.action = args.config_action
        return cmd_config(env, args)
    if cmd == "endpoint":
        if args.endpoint_action == "list":
            return cmd_endpoint_list(env, args)
        if args.endpoint_action == "add":
            return cmd_endpoint_add(env, args)
        raise CliError(EXIT_USAGE, "endpoint 需要子命令 list|add")
    if cmd == "warp":
        if not args.warp_action:
            raise CliError(EXIT_USAGE, "warp 需要子命令 status|ensure|mark|domain|menu 等")
        return cmd_warp(env, args)
    if cmd == "feeder":
        if not args.feeder_action:
            raise CliError(EXIT_USAGE, "feeder 需要子命令 ensure|run|status|stop|restart|check")
        return cmd_feeder(env, args)
    if cmd == "uninstall":
        return cmd_uninstall(env, args)
    raise CliError(EXIT_USAGE, "缺子命令（--help 查看用法）")


def emit(json_mode, code, data, error, text=""):
    if json_mode:
        print(json.dumps({"ok": code == EXIT_OK, "code": code,
                          "data": data, "error": error}, ensure_ascii=False))
    elif error:
        print(f"错误（code={code}）: {error}", file=sys.stderr)
        if text:
            print(text)
        elif data is not None:
            print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(text if text else json.dumps(data, ensure_ascii=False, indent=2))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    json_mode = "--json" in argv
    # --help/-h 交给 argparse 正常打印（退出 0），不包 JSON
    try:
        args = build_parser().parse_args(argv)
    except CliError as e:
        emit(json_mode, e.code, e.data, e.message)
        return e.code
    except SystemExit as e:  # --help
        return int(e.code or 0)
    json_mode = bool(getattr(args, "json", False)) or json_mode
    env = Env.from_os()
    try:
        result = dispatch(env, args)
    except CliError as e:
        emit(json_mode, e.code, e.data, e.message)
        return e.code
    except BrokenPipeError:
        return EXIT_FAIL
    except Exception as e:  # 兜底：运行失败，细节进 stderr
        import traceback
        traceback.print_exc(file=sys.stderr)
        emit(json_mode, EXIT_FAIL, None, f"运行失败: {e}")
        return EXIT_FAIL
    emit(json_mode, result.code, result.data, None, result.text)
    return result.code


if __name__ == "__main__":
    sys.exit(main())
