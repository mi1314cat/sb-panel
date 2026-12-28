#!/usr/bin/env python3
"""catmi 统一布局: 客户端默认根迁移 + 旧路径软链 + 隔离根不劫持。"""
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent


def seed_client(root: pathlib.Path, ui_path: str):
    (root / "conf").mkdir(parents=True)
    (root / "core").mkdir()
    (root / "nodes").mkdir()
    (root / "share-state").mkdir()
    (root / "ui").mkdir()
    (root / "ui" / "index.html").write_text("ui")
    (root / "conf" / "00-mixed.json").write_text(json.dumps(
        {"inbounds": [{"type": "mixed", "tag": "mixed-in",
                       "listen": "127.0.0.1", "listen_port": 12080}]}))
    (root / "conf" / "01-clash.json").write_text(json.dumps(
        {"experimental": {"clash_api": {
            "external_controller": "127.0.0.1:19091",
            "external_ui": ui_path}}}))
    (root / "conf" / "90-outbounds.json").write_text(json.dumps(
        {"outbounds": [{"type": "direct", "tag": "direct"}],
         "route": {"final": "direct"}}))
    core = root / "core" / "sing-box"
    core.write_text("#!/bin/sh\n"
                    "case \"$1\" in version) echo 'sing-box version 1.14.11';;"
                    " check) exit 0;; *) exit 0;; esac\n")
    core.chmod(0o755)
    (root / "marker.txt").write_text("keep-me")


def run_install(env_extra):
    env = dict(os.environ)
    env.pop("http_proxy", None); env.pop("https_proxy", None)
    env.update(env_extra)
    return subprocess.run(
        ["bash", str(REPO / "install.sh"), "client", "--noninteractive",
         "--local", str(REPO)],
        capture_output=True, text=True, env=env, timeout=120)


class CatmiLayout(unittest.TestCase):
    def test_defaults_in_source(self):
        install = (REPO / "install.sh").read_text()
        client = (REPO / "src/client/client.sh").read_text()
        self.assertIn('CLI_ROOT="${CLI_ROOT:-/root/catmi/sing-box-client}"', install)
        self.assertIn('CLIENT_ROOT="${CLIENT_ROOT:-/root/catmi/sing-box-client}"', client)
        self.assertIn("sb_systemd_managed", client)

    def test_migrate_old_to_new_with_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            old, new = td / "opt-sb-client", td / "catmi" / "sing-box-client"
            seed_client(old, str(old / "ui"))
            r = run_install({"CLI_ROOT": str(new),
                             "SB_CLIENT_MIGRATE_FROM": str(old),
                             "SRV_ROOT": str(td / "srv")})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue(old.is_symlink())
            self.assertEqual(os.path.realpath(old), str(new))
            self.assertEqual((new / "marker.txt").read_text(), "keep-me")
            self.assertTrue((new / "client.sh").is_file())
            clash = json.loads((new / "conf/01-clash.json").read_text())
            self.assertEqual(
                clash["experimental"]["clash_api"]["external_ui"],
                str(new / "ui"))
            self.assertEqual(oct(new.stat().st_mode)[-3:], "700")

    def test_isolated_root_does_not_touch_old(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            new = td / "iso" / "sing-box-client"
            seed_client(new, str(new / "ui"))
            r = run_install({"CLI_ROOT": str(new),
                             "SRV_ROOT": str(td / "srv")})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue((new / "client.sh").is_file())
            # 未显式 SB_CLIENT_MIGRATE_FROM: 不得把现网 /opt/sb-client 变成指向隔离根的软链
            if os.path.islink("/opt/sb-client"):
                self.assertNotEqual(os.path.realpath("/opt/sb-client"), str(new))


if __name__ == "__main__":
    unittest.main()
