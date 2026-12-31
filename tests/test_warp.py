import importlib.util, json, os, pathlib, sys, tempfile, unittest
from unittest import mock

ROOT = pathlib.Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location("sbcli", ROOT / "src/conf/sbcli.py")
sb = importlib.util.module_from_spec(spec); sys.modules["sbcli"] = sb
spec.loader.exec_module(sb)


def fake_provider(kind, **kw):
    if kind == "outbound":
        return {"fragment": {"endpoints": [{"type": "wireguard", "tag": "warp",
                                            "private_key": "x"}]}, "notes": [], "requires": []}
    if kind == "dns":
        return {"fragment": {"dns": {"servers": [
            {"type": "https", "tag": "warp-dns", "server": "1.1.1.1", "detour": "warp"},
            {"type": "local", "tag": "local"}],
            "rules": [], "strategy": "ipv4_only"},
            "route": {"default_domain_resolver": "local"}}, "notes": [], "requires": []}
    out = []
    if kw["fail_mode"] == "open":
        out = [{"type": "selector", "tag": "warp-fallback",
                "outbounds": ["warp", "warp-direct-v4"], "default": "warp"},
               {"type": "direct", "tag": "warp-direct-v4",
                "domain_resolver": {"server": "local", "strategy": "ipv4_only"}}]
    return {"fragment": {"outbounds": out, "route": {"rules": []}},
            "notes": [], "requires": []}


class WarpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.env = sb.Env(root=root, config_dir=root / "config",
                          out_dir=root / "out", backup_dir=root / "backup",
                          bin=root / "sing-box", service="sing-box-test")
        self.env.ensure_dirs()
        sb.write_json(self.env.config_dir / "00-direct.json",
                      {"outbounds": [{"type": "direct", "tag": "direct"}]})
        for tag, port in (("n1", 31001), ("n2", 31002)):
            sb.write_json(self.env.config_dir / f"ss-{tag}.json",
                          {"inbounds": [{"type": "shadowsocks", "tag": tag,
                                         "listen": "::", "listen_port": port}]})

    def tearDown(self):
        self.tmp.cleanup()

    def state(self, **kw):
        d = sb.warp_default_state(); d.update(kw); return sb.warp_normalize_state(d)

    def test_inactive_no_provider_call(self):
        def boom(*a, **k):
            raise AssertionError("must not call warp-core")
        cfg, rep = sb.warp_build_config(self.env, self.state(), provider=boom)
        self.assertIsNone(cfg); self.assertFalse(rep["active"])

    def test_mark_domain_order_and_guards(self):
        cfg, rep = sb.warp_build_config(
            self.env, self.state(marked_nodes=["n1"], domains=["example.com"]),
            provider=fake_provider)
        rules = cfg["route"]["rules"]
        self.assertEqual(rules[0], {"action": "sniff"})
        kinds = [(r.get("domain_suffix"), r.get("inbound"), r.get("outbound"),
                  r.get("action")) for r in rules]
        # 域名规则在标记规则之前；v6 护栏在各自目标规则之前
        self.assertLess(kinds.index((["example.com"], None, None, "reject")),
                        kinds.index((["example.com"], None, "warp-fallback", None)))
        self.assertLess(kinds.index((["example.com"], None, "warp-fallback", None)),
                        kinds.index((None, ["n1"], "warp-fallback", None)))
        self.assertIn((None, ["n1"], None, "reject"), kinds)
        # selector 默认 warp（优先级），不是 urltest
        sel = [o for o in cfg["outbounds"] if o["type"] == "selector"][0]
        self.assertEqual(sel["default"], "warp")
        self.assertNotIn("urltest", json.dumps(cfg))
        # DNS 经 selector 回退、strategy 不全局强制
        warp_dns = [s for s in cfg["dns"]["servers"] if s["tag"] == "warp-dns"][0]
        self.assertEqual(warp_dns["detour"], "warp-fallback")
        self.assertNotIn("strategy", cfg["dns"])
        self.assertEqual(cfg["experimental"]["clash_api"]["external_controller"],
                         "127.0.0.1:19091")

    def test_landing_first_and_failover_unsupported(self):
        sb.write_json(self.env.config_dir / "03-route.json",
                      {"route": {"rules": [{"inbound": ["n1"], "outbound": "hk"}]}})
        sb.write_json(self.env.config_dir / "outbound-01.json",
                      {"outbounds": [{"type": "socks", "tag": "hk",
                                      "server": "127.0.0.1", "server_port": 1080}]})
        cfg, rep = sb.warp_build_config(
            self.env, self.state(marked_nodes=["n1"], domains=["example.com"]),
            provider=fake_provider)
        rules = cfg["route"]["rules"]
        landing_idx = rules.index({"inbound": ["n1"], "outbound": "hk"})
        domain_idx = [i for i, r in enumerate(rules) if r.get("domain_suffix")][0]
        self.assertLess(landing_idx, domain_idx)
        self.assertNotIn({"inbound": ["n1"], "outbound": "warp-fallback"}, rules)
        with self.assertRaises(sb.CliError):
            sb.warp_build_config(self.env, self.state(
                marked_nodes=["n1"], landing_failover=True), provider=fake_provider)

    def test_fail_closed_no_selector(self):
        cfg, _ = sb.warp_build_config(
            self.env, self.state(marked_nodes=["n1"], fail_open=False),
            provider=fake_provider)
        self.assertEqual(cfg["outbounds"], [])
        self.assertIn({"inbound": ["n1"], "outbound": "warp"}, cfg["route"]["rules"])

    def test_ensure_auto_install_off_no_false_success(self):
        with mock.patch.dict(os.environ, {"SB_WARP_CORE_BIN": "/nonexistent/warp-core",
                                          "SB_WARP_AUTO_INSTALL": "0"}):
            with self.assertRaises(sb.CliError) as cm:
                sb.warp_ensure(self.env)
            self.assertIn("自动安装已关闭", cm.exception.message)
            st = sb.warp_status_data(self.env)
            self.assertFalse(st["installed"])
            self.assertTrue(any("未安装" in w for w in st["warnings"]))

    def test_state_migration_and_bad_domain(self):
        d = sb.warp_normalize_state({"marked": {"n1": True},
                                     "domains": "Example.COM, example.com",
                                     "fail_mode": "closed"})
        self.assertEqual(d["marked_nodes"], ["n1"])
        self.assertEqual(d["domains"], ["example.com"])
        self.assertFalse(d["fail_open"])
        with self.assertRaises(sb.CliError):
            sb.warp_normalize_domain("1.2.3.4")


if __name__ == "__main__":
    unittest.main()
