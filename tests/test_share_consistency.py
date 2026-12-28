#!/usr/bin/env python3
"""share.sh 一致性校验 / 悬空产物自愈回归测试。

2026-12-28 实锤: sbcli 建的 shadowtls 客户端外壳 tag 是 "<tag>-shadowtls",
菜单/batch 是 "<tag>-out"; share.sh 校验只剥 "-out", 节点明明活着也被误判
"产物旧" 中止 create-all。另: 节点已删的悬空产物应被聚合前隔离自愈,
不能拖死全部节点分享; 配置为空时绝不隔离任何产物。

运行: python3 -m unittest discover -s tests -v   (在 repo 根目录)
"""
import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SHARE = REPO / "src" / "conf" / "share.sh"


class ShareConsistencyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sb-share-test-")
        self.root = Path(self.tmp.name) / "sing-box"
        (self.root / "config").mkdir(parents=True)
        (self.root / "out").mkdir(parents=True)
        # 真监听一个端口, 让 ss 探活通过 (校验会查真实套接字)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.env = {**os.environ, "SB_ROOT": str(self.root),
                    "SB_SERVER_NAME": "SB"}
        for k in ("SB_CONFIG_DIR", "SB_OUT_DIR"):
            self.env.pop(k, None)

    def tearDown(self):
        self.sock.close()
        self.tmp.cleanup()

    def write_node(self, shell_suffix):
        """shadowtls01 节点: 服务端 inbound shadowtls01 + 内层, 客户端双 outbound。"""
        cfg = {"inbounds": [
            {"type": "shadowtls", "tag": "shadowtls01", "listen": "::",
             "listen_port": self.port, "version": 3,
             "detour": "shadowtls01-inner"},
            {"type": "shadowsocks", "tag": "shadowtls01-inner",
             "listen": "127.0.0.1", "listen_port": self.port + 1},
        ]}
        (self.root / "config" / "shadowtls-shadowtls01.json").write_text(
            json.dumps(cfg))
        client = {"outbounds": [
            {"type": "shadowsocks", "tag": "shadowtls01",
             "detour": f"shadowtls01{shell_suffix}"},
            {"type": "shadowtls", "tag": f"shadowtls01{shell_suffix}",
             "server": "203.0.113.7", "server_port": self.port, "version": 3},
        ]}
        (self.root / "out" / "sb_client-shadowtls01.json").write_text(
            json.dumps(client))

    def run_share(self, script):
        return subprocess.run(
            ["bash", "-c", f'source "{SHARE}"; {script}'],
            capture_output=True, text=True, env=self.env, timeout=60)

    def test_legacy_sbcli_shell_suffix_passes_check(self):
        self.write_node("-shadowtls")
        p = self.run_share("sb_share_consistency_check shadowtls01")
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_menu_shell_suffix_passes_check(self):
        self.write_node("-out")
        p = self.run_share("sb_share_consistency_check shadowtls01")
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_aggregate_with_prefix_passes_check(self):
        # 聚合后 tag 变 SB-shadowtls01-shadowtls (RN 实锤形态)
        self.write_node("-shadowtls")
        p = self.run_share(
            "gen_full_profile >/dev/null && sb_share_consistency_check all")
        self.assertEqual(p.returncode, 0, p.stderr)
        agg = json.loads((self.root / "out" / "sb_client-all.json").read_text())
        tags = [o["tag"] for o in agg["outbounds"]]
        self.assertIn("SB-shadowtls01-shadowtls", tags)

    def test_orphan_artifact_quarantined_not_blocking(self):
        self.write_node("-out")
        orphan = self.root / "out" / "sb_client-ghost01.json"
        orphan.write_text(json.dumps({"outbounds": [
            {"type": "vless", "tag": "ghost01", "server": "203.0.113.7",
             "server_port": 29999}]}))
        p = self.run_share(
            "gen_full_profile >/dev/null && sb_share_consistency_check all")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(orphan.exists(), "悬空产物应被隔离改名")
        quarantined = list((self.root / "out").glob(
            "sb_client-ghost01.json.orphan-*"))
        self.assertEqual(len(quarantined), 1)
        agg = json.loads((self.root / "out" / "sb_client-all.json").read_text())
        self.assertNotIn("SB-ghost01", [o["tag"] for o in agg["outbounds"]])

    def test_no_prune_when_config_empty(self):
        orphan = self.root / "out" / "sb_client-ghost01.json"
        orphan.write_text(json.dumps({"outbounds": [
            {"type": "vless", "tag": "ghost01", "server_port": 29999}]}))
        p = self.run_share("sb_prune_orphan_artifacts")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(orphan.exists(), "配置为空时绝不隔离产物")

    def test_truly_missing_node_still_rejected_single(self):
        # 单节点分享不走聚合自愈: 产物对不上配置必须如实拒发, 不假成功
        self.write_node("-out")
        (self.root / "out" / "sb_client-ghost01.json").write_text(json.dumps(
            {"outbounds": [{"type": "vless", "tag": "ghost01",
                            "server_port": 29999}]}))
        p = self.run_share("sb_share_consistency_check ghost01")
        self.assertEqual(p.returncode, 1, p.stderr)


class SbcliShadowtlsNamingTest(unittest.TestCase):
    def test_new_shadowtls_shell_tag_is_out_suffix(self):
        import stat
        import sys
        with tempfile.TemporaryDirectory(prefix="sbcli-st-") as td:
            root = Path(td) / "sing-box"
            fake = Path(td) / "sing-box-bin"
            fake.write_text("#!/bin/sh\n"
                            "case \"$1\" in version) echo 'sing-box version 1.14.2';;"
                            " check) exit 0;; *) exit 1;; esac\n")
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            env = {**os.environ, "SB_ROOT": str(root), "SB_BIN": str(fake)}
            p = subprocess.run(
                [sys.executable, str(REPO / "src" / "conf" / "sbcli.py"),
                 "--json", "node", "add", "shadowtls", "--port", "23101",
                 "--tag", "shadowtls01", "--server", "203.0.113.7"],
                capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            client = json.loads(
                (root / "out" / "sb_client-shadowtls01.json").read_text())
            tags = [o["tag"] for o in client["outbounds"]]
            self.assertEqual(tags, ["shadowtls01", "shadowtls01-out"])
            self.assertEqual(client["outbounds"][0]["detour"], "shadowtls01-out")


if __name__ == "__main__":
    unittest.main()
