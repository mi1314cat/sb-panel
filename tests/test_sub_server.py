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


if __name__ == "__main__":
    unittest.main()
