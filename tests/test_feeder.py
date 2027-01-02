#!/usr/bin/env python3
"""sbcli feeder 接口测试：临时 SB_ROOT + 假 SB_BIN（check/run/version）。

运行: python3 -m unittest tests.test_feeder -v（repo 根目录）
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SBCLI = REPO / "src" / "conf" / "sbcli.py"

FAKE_BIN = """#!/bin/sh
case "$1" in
  version) echo "sing-box version 1.14.12";;
  check)
    if grep -qs BADCHECK "$3" 2>/dev/null; then echo "unknown field BADCHECK" >&2; exit 1; fi
    exit 0;;
  run) exec sleep 60;;
  *) echo "unknown fake command: $*" >&2; exit 1;;
esac
"""


class FeederTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sbcli-feeder-")
        self.root = Path(self.tmp.name) / "sing-box"
        self.root.mkdir(parents=True)
        self.bin = self.root / "sing-box"
        self.bin.write_text(FAKE_BIN)
        self.bin.chmod(0o755)
        self.env = {**os.environ, "SB_ROOT": str(self.root),
                    "SB_BIN": str(self.bin), "SB_FEEDER_MODE": "process",
                    "SB_SYSTEMD_UNIT_DIR": str(Path(self.tmp.name) / "units")}

    def tearDown(self):
        for name in ("hy2", "other"):
            self.cli("feeder", "stop", "--name", name)
        self.tmp.cleanup()

    def cli(self, *args):
        p = subprocess.run([sys.executable, str(SBCLI), "--json", *args],
                           capture_output=True, text=True, env=self.env, timeout=60)
        try:
            body = json.loads(p.stdout)
        except json.JSONDecodeError:
            body = {"ok": False, "raw": p.stdout, "stderr": p.stderr}
        return p.returncode, body

    def write_cfg(self, name="cfg.json", port=29193, bad=False):
        cfg = {"inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1",
                             "listen_port": port}],
               "outbounds": [{"type": "direct", "tag": "direct"}]}
        if bad:
            cfg["BADCHECK"] = True
        p = Path(self.tmp.name) / name
        p.write_text(json.dumps(cfg))
        return p

    def test_ensure_existing(self):
        rc, b = self.cli("feeder", "ensure")
        self.assertEqual(rc, 0, b)
        self.assertEqual(b["data"]["version"], "1.14.12")
        self.assertFalse(b["data"]["installed"])

    def test_ensure_missing_no_install(self):
        self.bin.unlink()
        rc, b = self.cli("feeder", "ensure", "--no-install")
        self.assertEqual(rc, 4, b)
        self.assertFalse(b["ok"])

    def test_check_ok_and_bad(self):
        rc, b = self.cli("feeder", "check", "--config", str(self.write_cfg()))
        self.assertEqual(rc, 0, b)
        self.assertEqual(b["data"]["inbound_ports"], [29193])
        rc, b = self.cli("feeder", "check", "--config",
                         str(self.write_cfg("bad.json", bad=True)))
        self.assertEqual(rc, 3, b)
        self.assertFalse(b["ok"])

    def test_run_status_restart_stop(self):
        cfg = self.write_cfg()
        rc, b = self.cli("feeder", "run", "--config", str(cfg), "--name", "hy2")
        self.assertEqual(rc, 0, b)
        self.assertTrue(b["data"]["active"])
        self.assertEqual(b["data"]["unit"], "sb-feeder-hy2")
        rc, b = self.cli("feeder", "status", "--name", "hy2")
        self.assertTrue(b["data"]["active"])
        rc, b = self.cli("feeder", "restart", "--name", "hy2")
        self.assertEqual(rc, 0, b)
        self.assertTrue(b["data"]["active"])
        rc, b = self.cli("feeder", "stop", "--name", "hy2")
        self.assertEqual(rc, 0, b)
        self.assertFalse(b["data"]["active"])

    def test_run_bad_config_no_start(self):
        rc, b = self.cli("feeder", "run", "--config",
                         str(self.write_cfg("bad.json", bad=True)), "--name", "hy2")
        self.assertEqual(rc, 3, b)
        rc, b = self.cli("feeder", "status", "--name", "hy2")
        self.assertEqual(rc, 4, b)  # 未落盘

    def test_multi_caller_isolation(self):
        self.cli("feeder", "run", "--config", str(self.write_cfg("a.json", 29193)),
                 "--name", "hy2")
        self.cli("feeder", "run", "--config", str(self.write_cfg("b.json", 29194)),
                 "--name", "other")
        rc, b = self.cli("feeder", "status")
        self.assertEqual(b["data"]["count"], 2)
        self.cli("feeder", "stop", "--name", "hy2")
        rc, b = self.cli("feeder", "status", "--name", "other")
        self.assertTrue(b["data"]["active"])  # 停一个不影响另一个

    def test_capabilities_feeder(self):
        rc, b = self.cli("capabilities")
        self.assertEqual(rc, 0, b)
        for k in ("feeder.ensure", "feeder.run", "feeder.status",
                  "feeder.stop", "feeder.restart", "feeder.check"):
            self.assertTrue(b["data"]["commands"][k]["supported"], k)


if __name__ == "__main__":
    unittest.main()
