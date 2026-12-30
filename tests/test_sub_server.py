import importlib.util
import json
import os
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location(
    "sub_server",
    os.path.join(os.path.dirname(__file__), "..", "src", "client",
                 "sub_server.py"))
ss = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ss)

DOMAIN_NODE = {"type": "vless", "tag": "cdn", "server": "example.com",
               "server_port": 443,
               "uuid": "00000000-0000-4000-8000-000000000001",
               "tls": {"enabled": True, "server_name": "example.com"},
               "transport": {"type": "ws", "path": "/"}}
DNS2 = {"dns": {"servers": [
    {"type": "https", "tag": "doh-main", "server": "223.5.5.5",
     "tls": {"enabled": True, "server_name": "dns.alidns.com"}},
    {"type": "https", "tag": "doh-fallback", "server": "1.1.1.1",
     "tls": {"enabled": True, "server_name": "cloudflare-dns.com"}}],
    "final": "doh-fallback"}}


def load(frags, tun=True):
    with tempfile.TemporaryDirectory() as d:
        for name, obj in frags.items():
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)
        return json.loads(ss.load_config(d, with_tun=tun))


def out_frag(route=None):
    return {"90-outbounds.json": {
        "outbounds": [dict(DOMAIN_NODE),
                      {"type": "selector", "tag": "PROXY",
                       "outbounds": ["cdn"], "default": "cdn"}],
        "route": route or {"final": "PROXY", "rules": []}}}


class DomainResolverTest(unittest.TestCase):
    def test_old_conf_no_resolver_tun(self):
        # 家里 CBOX 1.14.4 报错场景: 双 DNS + 域名节点 + 无 resolver
        cfg = load({"02-dns.json": DNS2, **out_frag()})
        self.assertEqual(cfg["route"]["default_domain_resolver"],
                         {"server": "doh-main"})
        by_tag = {s["tag"]: s for s in cfg["dns"]["servers"]}
        self.assertNotIn("detour", by_tag["doh-main"])  # 引导直连
        self.assertEqual(by_tag["doh-fallback"]["detour"], "PROXY")
        self.assertEqual(cfg["dns"]["final"], "doh-fallback")

    def test_old_conf_no_resolver_no_tun(self):
        cfg = load({"02-dns.json": DNS2, **out_frag()}, tun=False)
        self.assertEqual(cfg["route"]["default_domain_resolver"],
                         {"server": "doh-main"})

    def test_no_dns_at_all(self):
        cfg = load(out_frag())
        self.assertEqual(cfg["route"]["default_domain_resolver"],
                         {"server": "dns-direct"})
        self.assertEqual(cfg["dns"]["servers"][0]["tag"], "dns-direct")

    def test_dangling_resolver_repaired(self):
        frag = out_frag({"final": "PROXY", "rules": [],
                         "default_domain_resolver": {"server": "gone"}})
        cfg = load({"02-dns.json": DNS2, **frag})
        self.assertEqual(cfg["route"]["default_domain_resolver"],
                         {"server": "doh-main"})

    def test_outbound_dangling_domain_resolver_repaired(self):
        frag = out_frag()
        frag["90-outbounds.json"]["outbounds"][0]["domain_resolver"] = \
            {"server": "gone"}
        cfg = load({"02-dns.json": DNS2, **frag})
        self.assertEqual(cfg["outbounds"][1]["domain_resolver"],
                         {"server": "doh-main"})

    def test_existing_resolver_kept_detour_stripped(self):
        dns = json.loads(json.dumps(DNS2))
        dns["dns"]["servers"][0]["detour"] = "PROXY"
        frag = out_frag({"final": "PROXY", "rules": [],
                         "default_domain_resolver": "doh-main"})
        cfg = load({"02-dns.json": dns, **frag})
        self.assertEqual(cfg["route"]["default_domain_resolver"],
                         {"server": "doh-main"})
        by_tag = {s["tag"]: s for s in cfg["dns"]["servers"]}
        self.assertNotIn("detour", by_tag["doh-main"])


class DuplicateDirectTest(unittest.TestCase):
    FRAGS = {
        "02-dns.json": DNS2,
        "90-outbounds.json": {
            "outbounds": [{"type": "direct", "tag": "direct"},
                          dict(DOMAIN_NODE),
                          {"type": "selector", "tag": "PROXY",
                           "outbounds": ["cdn"], "default": "cdn"}],
            "route": {"final": "PROXY",
                      "rules": [{"ip_is_private": True,
                                 "outbound": "direct"}]}},
        # 外部导入片段自带 direct + 不同的 final
        "90-pcc.json": {
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct", "rules": []}}}

    def test_load_dedupes_direct(self):
        cfg = load(json.loads(json.dumps(self.FRAGS)), tun=False)
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertEqual(tags.count("direct"), 1)
        self.assertEqual(cfg["route"]["final"], "PROXY")

    def test_migrate_dedupes_and_unifies_final(self):
        with tempfile.TemporaryDirectory() as root:
            conf = os.path.join(root, "conf"); os.makedirs(conf)
            for name, obj in self.FRAGS.items():
                with open(os.path.join(conf, name), "w") as fh:
                    json.dump(obj, fh)
            ss.migrate_confdir(conf)
            finals, direct_count = set(), 0
            for name in os.listdir(conf):
                if not name.endswith(".json"):
                    continue
                frag = json.load(open(os.path.join(conf, name)))
                if isinstance(frag.get("route"), dict):
                    finals.add(frag["route"].get("final"))
                direct_count += sum(
                    1 for o in frag.get("outbounds") or []
                    if o.get("tag") == "direct")
            self.assertEqual(direct_count, 1)
            self.assertEqual(finals, {"PROXY"})
            # 幂等
            ss.migrate_confdir(conf)
            cfg = json.loads(ss.load_config(conf, with_tun=False))
            self.assertEqual(
                [o["tag"] for o in cfg["outbounds"]].count("direct"), 1)


class LanFixTest(unittest.TestCase):
    def test_android_fallback_forced_over_stale_strategy(self):
        frag = out_frag({"final": "PROXY", "rules": [],
                         "default_network_strategy": "default"})
        with tempfile.TemporaryDirectory() as d:
            for name, obj in {"02-dns.json": DNS2, **frag}.items():
                with open(os.path.join(d, name), "w") as fh:
                    json.dump(obj, fh)
            cfg = json.loads(ss.load_config(d, with_tun=True,
                                            platform="android"))
        self.assertEqual(cfg["route"]["default_network_strategy"], "fallback")

    def test_dangling_final_forces_default_auto(self):
        frag = {"90-outbounds.json": {
            "outbounds": [dict(DOMAIN_NODE),
                          {"type": "urltest", "tag": "AUTO",
                           "outbounds": ["cdn"]},
                          {"type": "selector", "tag": "PROXY",
                           "outbounds": ["cdn", "AUTO"], "default": "cdn"}],
            "route": {"final": "GONE", "rules": []}}}
        cfg = load({"02-dns.json": DNS2, **frag})
        by = {o["tag"]: o for o in cfg["outbounds"]}
        self.assertEqual(cfg["route"]["final"], "PROXY")
        self.assertEqual(by["PROXY"]["default"], "AUTO")

    def test_kernel_check_strips_android_field(self):
        # 假内核: 配置含 override_android_vpn 就失败 (模拟 Linux 内核)
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "sing-box")
            with open(fake, "w") as fh:
                fh.write('#!/bin/sh\n'
                         'grep -q override_android_vpn "$3" && exit 1\n'
                         'exit 0\n')
            os.chmod(fake, 0o755)
            body = json.dumps(
                {"route": {"override_android_vpn": True},
                 "outbounds": [{"type": "direct", "tag": "direct"}]}
            ).encode()
            old = os.environ.get("SB_KERNEL_BIN")
            os.environ["SB_KERNEL_BIN"] = fake
            ss._CHECK_CACHE.clear()
            try:
                self.assertEqual(ss.kernel_check(body, d), "ok")
            finally:
                ss._CHECK_CACHE.clear()
                if old is None:
                    os.environ.pop("SB_KERNEL_BIN", None)
                else:
                    os.environ["SB_KERNEL_BIN"] = old


if __name__ == "__main__":
    unittest.main()


class MigrateTest(unittest.TestCase):
    def test_migrate_old_conf_and_sub_json(self):
        # 用户实机场景: sub.json route resolver=None + 域名节点 + 双 DNS,
        # 更新重启后仍报错。迁移须持久化回片段并重写快照, 且幂等。
        with tempfile.TemporaryDirectory() as root:
            conf = os.path.join(root, "conf")
            state = os.path.join(root, "share-state")
            os.makedirs(conf); os.makedirs(state)
            frags = {"02-dns.json": DNS2, **out_frag()}
            for name, obj in frags.items():
                with open(os.path.join(conf, name), "w") as fh:
                    json.dump(obj, fh)
            snap = os.path.join(state, "sub.json")
            with open(snap, "w") as fh:
                json.dump({"outbounds": [DOMAIN_NODE],
                           "route": {"final": "PROXY"}}, fh)
            self.assertEqual(ss.migrate_confdir(conf), "doh-main")
            route_frag = json.load(open(os.path.join(
                conf, "90-outbounds.json")))
            self.assertEqual(
                route_frag["route"]["default_domain_resolver"],
                {"server": "doh-main"})
            self.assertTrue(os.path.exists(os.path.join(
                conf, "90-outbounds.json.bak-migrate")))
            snap_cfg = json.load(open(snap))
            self.assertEqual(
                snap_cfg["route"]["default_domain_resolver"],
                {"server": "doh-main"})
            # 安卓拉取路径
            cfg = json.loads(ss.load_config(conf, with_tun=True,
                                            platform="android"))
            self.assertEqual(cfg["route"]["default_domain_resolver"],
                             {"server": "doh-main"})
            self.assertTrue(cfg["route"]["override_android_vpn"])
            self.assertEqual(cfg["route"]["default_network_strategy"],
                             "fallback")
            # 幂等: 第二次不再改片段
            before = open(os.path.join(conf, "90-outbounds.json")).read()
            self.assertEqual(ss.migrate_confdir(conf), "doh-main")
            self.assertEqual(
                open(os.path.join(conf, "90-outbounds.json")).read(),
                before)

    def test_migrate_empty_conf_noop(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(ss.migrate_confdir(d))


class DefaultOutboundTest(unittest.TestCase):
    def test_proxy_src_selector_final_realigned(self):
        # armbian 实机: selector=PROXY-src_<hash>, final=PROXY -> FATAL
        frag = {"90-outbounds.json": {
            "outbounds": [dict(DOMAIN_NODE),
                          {"type": "selector", "tag": "PROXY-src_abc",
                           "outbounds": ["cdn", "gone"], "default": "gone"}],
            "route": {"final": "PROXY", "rules": []}}}
        cfg = load({"02-dns.json": DNS2, **frag})
        self.assertEqual(cfg["route"]["final"], "PROXY-src_abc")
        sel = [o for o in cfg["outbounds"] if o["tag"] == "PROXY-src_abc"][0]
        self.assertEqual(sel["outbounds"], ["cdn"])
        self.assertEqual(sel["default"], "cdn")
        by_tag = {s["tag"]: s for s in cfg["dns"]["servers"]}
        self.assertEqual(by_tag["doh-fallback"]["detour"], "PROXY-src_abc")

    def test_no_selector_builds_proxy(self):
        frag = {"90-outbounds.json": {
            "outbounds": [dict(DOMAIN_NODE)],
            "route": {"final": "PROXY", "rules": []}}}
        cfg = load({"02-dns.json": DNS2, **frag}, tun=False)
        self.assertEqual(cfg["route"]["final"], "PROXY")
        self.assertIn("PROXY", [o["tag"] for o in cfg["outbounds"]])

    def test_migrate_persists_final_fix(self):
        with tempfile.TemporaryDirectory() as root:
            conf = os.path.join(root, "conf"); os.makedirs(conf)
            frag = {"outbounds": [dict(DOMAIN_NODE),
                    {"type": "selector", "tag": "PROXY-src_abc",
                     "outbounds": ["cdn"], "default": "cdn"}],
                    "route": {"final": "PROXY", "rules": []}}
            with open(os.path.join(conf, "90-outbounds.json"), "w") as fh:
                json.dump(frag, fh)
            with open(os.path.join(conf, "02-dns.json"), "w") as fh:
                json.dump(DNS2, fh)
            ss.migrate_confdir(conf)
            saved = json.load(open(os.path.join(conf, "90-outbounds.json")))
            self.assertEqual(saved["route"]["final"], "PROXY-src_abc")
            self.assertIn("direct", [o["tag"] for o in saved["outbounds"]])


class UrltestDefaultTest(unittest.TestCase):
    def test_urltest_default_stripped_selector_kept(self):
        # armbian 实机: outbounds[19].default unknown field (AUTO urltest)
        frag = {"90-outbounds.json": {
            "outbounds": [dict(DOMAIN_NODE),
                          {"type": "urltest", "tag": "AUTO",
                           "outbounds": ["cdn"], "default": "cdn"},
                          {"type": "selector", "tag": "PROXY",
                           "outbounds": ["AUTO", "cdn"], "default": "AUTO"}],
            "route": {"final": "PROXY", "rules": []}}}
        cfg = load({**frag, "02-dns.json": DNS2}, tun=False)
        by = {o["tag"]: o for o in cfg["outbounds"]}
        self.assertNotIn("default", by["AUTO"])
        self.assertEqual(by["PROXY"]["default"], "AUTO")

    def test_migrate_strips_urltest_default_persisted(self):
        with tempfile.TemporaryDirectory() as root:
            conf = os.path.join(root, "conf"); os.makedirs(conf)
            frag = {"outbounds": [dict(DOMAIN_NODE),
                    {"type": "urltest", "tag": "AUTO",
                     "outbounds": ["cdn"], "default": "cdn"},
                    {"type": "selector", "tag": "PROXY",
                     "outbounds": ["AUTO"], "default": "AUTO"}],
                    "route": {"final": "PROXY", "rules": []}}
            with open(os.path.join(conf, "90-pcc.json"), "w") as fh:
                json.dump(frag, fh)
            with open(os.path.join(conf, "02-dns.json"), "w") as fh:
                json.dump(DNS2, fh)
            ss.migrate_confdir(conf)
            saved = json.load(open(os.path.join(conf, "90-pcc.json")))
            by = {o["tag"]: o for o in saved["outbounds"]}
            self.assertNotIn("default", by["AUTO"])
            self.assertEqual(by["PROXY"]["default"], "AUTO")

class KernelCheckTest(unittest.TestCase):
    def _fake_kernel(self, root, rc):
        p = os.path.join(root, "sing-box")
        with open(p, "w") as fh:
            fh.write("#!/bin/sh\necho boom >&2\nexit %d\n" % rc)
        os.chmod(p, 0o755)
        return p

    def test_kernel_check_ok_fail_unavailable(self):
        with tempfile.TemporaryDirectory() as root:
            conf = os.path.join(root, "conf"); os.makedirs(conf)
            os.environ["SB_KERNEL_BIN"] = self._fake_kernel(root, 0)
            try:
                self.assertEqual(ss.kernel_check(b'{"a":1}', conf), "ok")
                os.environ["SB_KERNEL_BIN"] = self._fake_kernel(root, 1)
                self.assertEqual(ss.kernel_check(b'{"a":2}', conf), "fail")
                os.environ["SB_KERNEL_BIN"] = os.path.join(root, "nope")
                # conf/../core/sing-box 不存在且 PATH 无 sing-box 时 unavailable;
                # 本机若装了 sing-box 则结果可能是 ok/fail, 只断言不抛异常
                self.assertIn(ss.kernel_check(b'{"a":3}', conf),
                              ("ok", "fail", "unavailable"))
            finally:
                del os.environ["SB_KERNEL_BIN"]


class SelectorDefaultAutoTest(unittest.TestCase):
    def test_phone_import_defaults_to_auto_not_dead_first_node(self):
        # 手机实测: AUTO 有可用节点, default 却落死节点导致全灭
        frag = {"90-outbounds.json": {
            "outbounds": [dict(DOMAIN_NODE),
                          {"type": "hysteria2", "tag": "dead",
                           "server": "192.0.2.1", "server_port": 443,
                           "password": "x",
                           "tls": {"enabled": True, "insecure": True}},
                          {"type": "selector", "tag": "PROXY",
                           "outbounds": ["dead", "cdn", "AUTO"],
                           "default": "dead"},
                          {"type": "urltest", "tag": "AUTO",
                           "outbounds": ["dead", "cdn"],
                           "url": "https://www.gstatic.com/generate_204",
                           "interval": "3m"}],
            "route": {"final": "PROXY", "rules": []}}}
        frag.update({"02-dns.json": DNS2})
        cfg = load(frag)
        by = {o["tag"]: o for o in cfg["outbounds"]}
        self.assertEqual(by["PROXY"]["default"], "AUTO")
        self.assertNotIn("override_android_vpn", cfg["route"])


class AndroidDirectNodeTest(unittest.TestCase):
    def test_android_keeps_ipv6_direct_in_auto_and_override(self):
        frag = {"90-outbounds.json": {
            "outbounds": [dict(DOMAIN_NODE),
                          {"type": "hysteria2", "tag": "v6node",
                           "server": "2001:db8::1", "server_port": 443,
                           "password": "x",
                           "tls": {"enabled": True, "insecure": True}},
                          {"type": "selector", "tag": "PROXY",
                           "outbounds": ["v6node", "cdn", "AUTO"],
                           "default": "v6node"},
                          {"type": "urltest", "tag": "AUTO",
                           "outbounds": ["v6node", "cdn"],
                           "url": "https://www.gstatic.com/generate_204",
                           "interval": "3m"}],
            "route": {"final": "PROXY", "rules": []}},
            "02-dns.json": DNS2}
        with tempfile.TemporaryDirectory() as d:
            for name, obj in frag.items():
                with open(os.path.join(d, name), "w") as fh:
                    json.dump(obj, fh)
            cfg = json.loads(ss.load_config(d, with_tun=True,
                                            platform="android"))
            desk = json.loads(ss.load_config(d, with_tun=True,
                                             platform="desktop"))
        by = {o["tag"]: o for o in cfg["outbounds"]}
        # 回退: 直连节点不排除, AUTO 全成员靠 urltest 挑
        self.assertEqual(by["AUTO"]["outbounds"], ["v6node", "cdn"])
        self.assertTrue(cfg["route"]["override_android_vpn"])
        self.assertEqual(cfg["route"]["default_network_strategy"],
                         "fallback")
        self.assertIn("v6node", by["PROXY"]["outbounds"])
        self.assertEqual(by["PROXY"]["default"], "AUTO")
        by_d = {o["tag"]: o for o in desk["outbounds"]}
        self.assertEqual(by_d["AUTO"]["outbounds"], ["v6node", "cdn"])
        self.assertNotIn("override_android_vpn", desk["route"])
        self.assertNotIn("default_network_strategy", desk["route"])
