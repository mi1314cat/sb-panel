#!/usr/bin/env python3
"""sbcli 单元测试：临时 SB_ROOT + 假 SB_BIN + 假 systemctl（inactive）。

运行: python3 -m unittest discover -s tests -v   （在 repo 根目录）
"""
import hashlib
import http.server
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SBCLI = REPO / "src" / "conf" / "sbcli.py"

FAKE_BIN = """#!/bin/sh
# 假 sing-box: version / check（config 含 BADCHECK 则失败）/ generate reality-keypair
case "$1" in
  version) echo "sing-box version 1.14.2";;
  check)
    shift
    dir=""
    while [ $# -gt 0 ]; do [ "$1" = "-C" ] && dir="$2"; shift; done
    if grep -rqs BADCHECK "$dir" 2>/dev/null; then echo "fake check failed" >&2; exit 1; fi
    exit 0;;
  generate)
    if [ "$2" = "reality-keypair" ]; then
      echo "PrivateKey: fake-private-key"
      echo "PublicKey: fake-public-key"
      exit 0
    fi
    exit 1;;
  *) echo "unknown fake command: $*" >&2; exit 1;;
esac
"""

FAKE_SYSTEMCTL = """#!/bin/sh
# 假 systemctl: is-active 读 $SB_ROOT/.fake-active 标记；start/restart 置 active，stop 清除
case "$1" in
  is-active)
    if [ -f "$SB_ROOT/.fake-active" ]; then echo active; exit 0; fi
    echo inactive; exit 3;;
  start|restart) mkdir -p "$SB_ROOT"; touch "$SB_ROOT/.fake-active"; exit 0;;
  stop) rm -f "$SB_ROOT/.fake-active"; exit 0;;
  disable|daemon-reload) exit 0;;
  *) exit 0;;
esac
"""


class SbcliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sbcli-test-")
        self.root = Path(self.tmp.name) / "sing-box"
        self.fakebin = Path(self.tmp.name) / "fakebin"
        self.fakebin.mkdir(parents=True)
        self.sb_bin = self.fakebin / "sing-box"
        self.sb_bin.write_text(FAKE_BIN)
        (self.fakebin / "systemctl").write_text(FAKE_SYSTEMCTL)
        for f in (self.sb_bin, self.fakebin / "systemctl"):
            f.chmod(f.stat().st_mode | stat.S_IXUSR)
        self.env = {
            **os.environ,
            "SB_ROOT": str(self.root),
            "SB_BIN": str(self.sb_bin),
            "SB_SERVICE": "sing-box",
            "SB_SYSTEMD_UNIT_DIR": str(Path(self.tmp.name) / "units"),
            "PATH": str(self.fakebin) + os.pathsep + os.environ["PATH"],
        }
        # SB_CONFIG_DIR 等故意不设，验证默认派生
        for k in ("SB_CONFIG_DIR", "SB_OUT_DIR", "SB_BACKUP_DIR"):
            self.env.pop(k, None)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args, extra_env=None):
        env = {**self.env, **(extra_env or {})}
        p = subprocess.run([sys.executable, str(SBCLI), *args],
                           capture_output=True, text=True, env=env, timeout=60)
        return p

    def run_json(self, *args, extra_env=None):
        p = self.run_cli("--json", *args, extra_env=extra_env)
        try:
            payload = json.loads(p.stdout)
        except json.JSONDecodeError:
            self.fail(f"stdout 不是 JSON: rc={p.returncode} stdout={p.stdout!r} stderr={p.stderr!r}")
        self.assertEqual(set(payload), {"ok", "code", "data", "error"})
        self.assertEqual(payload["code"], p.returncode)
        self.assertEqual(payload["ok"], p.returncode == 0)
        return p, payload

    # ------------------------------------------------------------ help / 用法
    def test_help_exit0(self):
        p = self.run_cli("--help")
        self.assertEqual(p.returncode, 0)
        self.assertIn("node", p.stdout)
        p = self.run_cli("node", "add", "--help")
        self.assertEqual(p.returncode, 0)
        self.assertIn("--obfs-type", p.stdout)

    def test_unknown_command_exit2(self):
        p, payload = self.run_json("nosuchcmd")
        self.assertEqual(p.returncode, 2)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["error"])
        p, _ = self.run_json("node", "add", "nosuchproto")
        self.assertEqual(p.returncode, 2)
        p, _ = self.run_json()
        self.assertEqual(p.returncode, 2)

    def test_json_structure_and_status_inactive_exit1(self):
        p, payload = self.run_json("status")
        self.assertEqual(p.returncode, 1)  # inactive
        self.assertEqual(payload["data"]["service_state"], "inactive")
        self.assertEqual(payload["data"]["version"], "1.14.2")
        self.assertEqual(payload["data"]["node_count"], 0)
        p, payload = self.run_json("service", "status")
        self.assertEqual(p.returncode, 1)

    def test_service_start_stop(self):
        p, payload = self.run_json("service", "start")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["service_state"], "active")
        p, _ = self.run_json("status")
        self.assertEqual(p.returncode, 0)
        p, payload = self.run_json("service", "stop")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(payload["data"]["service_state"], "inactive")

    # ------------------------------------------------------------ node add
    def test_node_add_shadowsocks(self):
        p, payload = self.run_json("node", "add", "shadowsocks", "--port", "21001",
                                   "--tag", "ss1", "--server", "1.2.3.4")
        self.assertEqual(p.returncode, 0, p.stderr)
        data = payload["data"]
        self.assertEqual(data["tag"], "ss1")
        cfg = json.loads(Path(data["config_file"]).read_text())
        self.assertEqual(cfg["inbounds"][0]["type"], "shadowsocks")
        self.assertEqual(cfg["inbounds"][0]["listen_port"], 21001)
        self.assertEqual(cfg["inbounds"][0]["method"], "2022-blake3-aes-128-gcm")
        client = json.loads(Path(data["client_file"]).read_text())
        self.assertEqual(client["outbounds"][0]["server"], "1.2.3.4")
        self.assertEqual(client["outbounds"][0]["password"],
                         cfg["inbounds"][0]["password"])
        meta = json.loads(Path(data["meta_file"]).read_text())
        self.assertEqual(meta["proto"], "shadowsocks")
        self.assertTrue(Path(data["config_file"]).name == "shadowsocks-ss1.json")

    def test_node_add_vless_self_signed(self):
        p, payload = self.run_json("node", "add", "vless", "--port", "21002",
                                   "--tag", "v1", "--server", "example.org",
                                   "--domain", "example.org", "--transport", "ws",
                                   "--path", "/ws")
        self.assertEqual(p.returncode, 0, p.stderr)
        data = payload["data"]
        self.assertEqual(data["tls"]["mode"], "self-signed")
        crt = self.root / "certs" / "v1.crt"
        key = self.root / "certs" / "v1.key"
        self.assertTrue(crt.is_file() and key.is_file())
        self.assertTrue(data["tls"]["cert_sha256"])
        self.assertTrue(data["tls"]["insecure"])
        cfg = json.loads(Path(data["config_file"]).read_text())
        ib = cfg["inbounds"][0]
        self.assertEqual(ib["tls"]["certificate_path"], str(crt))
        self.assertEqual(ib["transport"], {"type": "ws", "path": "/ws",
                                           "headers": {"Host": "example.org"}})
        client = json.loads(Path(data["client_file"]).read_text())
        self.assertTrue(client["outbounds"][0]["tls"]["insecure"])

    def test_node_add_reality_and_hysteria2_fields(self):
        p, payload = self.run_json("node", "add", "reality", "--port", "21443",
                                   "--tag", "r1", "--server", "1.2.3.4")
        self.assertEqual(p.returncode, 0, p.stderr)
        cfg = json.loads(Path(payload["data"]["config_file"]).read_text())
        reality = cfg["inbounds"][0]["tls"]["reality"]
        self.assertEqual(reality["private_key"], "fake-private-key")
        client = json.loads(Path(payload["data"]["client_file"]).read_text())
        self.assertEqual(client["outbounds"][0]["tls"]["reality"]["public_key"],
                         "fake-public-key")
        self.assertEqual(client["outbounds"][0]["flow"], "xtls-rprx-vision")

        p, payload = self.run_json(
            "node", "add", "hysteria2", "--port", "21444", "--tag", "hy1",
            "--server", "1.2.3.4", "--masquerade", "https://example.com",
            "--bbr-profile", "aggressive", "--disable-chrome-parrot",
            "--obfs-type", "gecko", "--obfs-password", "obfspw",
            "--up-mbps", "50", "--down-mbps", "100")
        self.assertEqual(p.returncode, 0, p.stderr)
        cfg = json.loads(Path(payload["data"]["config_file"]).read_text())
        ib = cfg["inbounds"][0]
        self.assertEqual(ib["masquerade"], "https://example.com")
        self.assertEqual(ib["bbr_profile"], "aggressive")
        self.assertEqual(ib["obfs"], {"type": "gecko", "password": "obfspw"})
        client = json.loads(Path(payload["data"]["client_file"]).read_text())
        ob = client["outbounds"][0]
        self.assertTrue(ob["disable_chrome_parrot"])
        self.assertEqual(ob["bbr_profile"], "aggressive")
        self.assertEqual(ob["obfs"]["type"], "gecko")

    def test_node_add_duplicate_tag_and_port_exit3(self):
        p, _ = self.run_json("node", "add", "shadowsocks", "--port", "21001", "--tag", "ss1")
        self.assertEqual(p.returncode, 0, p.stderr)
        p, payload = self.run_json("node", "add", "shadowsocks", "--port", "21009",
                                   "--tag", "ss1")
        self.assertEqual(p.returncode, 3)
        self.assertIn("ss1", payload["error"])
        p, payload = self.run_json("node", "add", "trojan", "--port", "21001", "--tag", "t1")
        self.assertEqual(p.returncode, 3)
        self.assertIn("21001", payload["error"])

    def test_node_list_show_missing_exit4(self):
        self.run_json("node", "add", "shadowsocks", "--port", "21001", "--tag", "ss1")
        p, payload = self.run_json("node", "list")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(payload["data"]["count"], 1)
        self.assertEqual(payload["data"]["nodes"][0]["tag"], "ss1")
        p, payload = self.run_json("node", "show", "ss1")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(payload["data"]["inbound"]["type"], "shadowsocks")
        p, _ = self.run_json("node", "show", "ghost")
        self.assertEqual(p.returncode, 4)

    def test_node_del_requires_yes_and_deletes(self):
        self.run_json("node", "add", "shadowsocks", "--port", "21001", "--tag", "ss1")
        p, _ = self.run_json("node", "del", "ss1")
        self.assertEqual(p.returncode, 2)
        self.assertTrue((self.root / "config" / "shadowsocks-ss1.json").exists())
        p, payload = self.run_json("--yes", "node", "del", "ss1")  # 全局 --yes 在子命令前
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse((self.root / "config" / "shadowsocks-ss1.json").exists())
        self.assertFalse((self.root / "out" / "sb_client-ss1.json").exists())
        p, _ = self.run_json("node", "del", "ss1", "--yes")
        self.assertEqual(p.returncode, 4)

    def test_node_add_check_failure_rolls_back(self):
        # 密码含 BADCHECK → 假 bin check 失败 → 事务回滚、退出 1、无残留文件
        p, payload = self.run_json("node", "add", "trojan", "--port", "21003",
                                   "--tag", "bad1", "--password", "BADCHECK")
        self.assertEqual(p.returncode, 1)
        self.assertFalse((self.root / "config" / "trojan-bad1.json").exists())
        self.assertFalse((self.root / "out" / "sb_client-bad1.json").exists())
        self.assertFalse((self.root / "certs" / "bad1.crt").exists())

    # ------------------------------------------------------------ batch
    def test_batch_list_metadata(self):
        p, payload = self.run_json("batch", "list")
        self.assertEqual(p.returncode, 0)
        protos = {i["proto"]: i for i in payload["data"]["protocols"]}
        self.assertEqual(len(protos), 11)
        for item in protos.values():
            self.assertIn(item["exposure"], ("public", "cdn", "udp", "compat"))
            self.assertIn(item["risk"], ("low", "medium", "high"))
            self.assertIn("recommended", item)
        self.assertEqual(payload["data"]["recommended"],
                         ["reality", "hysteria2", "anytls", "shadowsocks"])

    def test_batch_dry_run_writes_nothing(self):
        p, payload = self.run_json("batch", "add", "--dry-run", "--port-start", "22000",
                                   "--server", "1.2.3.4")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(payload["data"]["dry_run"])
        plan = payload["data"]["plan"]
        self.assertEqual([i["proto"] for i in plan],
                         ["reality", "hysteria2", "anytls", "shadowsocks"])
        self.assertEqual([i["port"] for i in plan], [22000, 22001, 22002, 22003])
        self.assertFalse((self.root / "config").exists()
                         and list((self.root / "config").glob("*.json")))

    def test_batch_default_recommended_set(self):
        p, payload = self.run_json("batch", "add", "--port-start", "22000",
                                   "--server", "1.2.3.4")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["mode"], "recommended")
        self.assertEqual(payload["data"]["succeeded"], 4)
        self.assertEqual(payload["data"]["failed"], 0)
        for proto in ("reality", "hysteria2", "anytls", "shadowsocks"):
            self.assertTrue((self.root / "config" / f"{proto}-{proto}01.json").is_file(), proto)
            self.assertTrue((self.root / "out" / f"sb_client-{proto}01.json").is_file(), proto)
            self.assertTrue((self.root / "out" / f"sb_meta-{proto}01.json").is_file(), proto)
        # 再跑一遍：全部重名冲突 → 全部失败退出 1（非部分成功）
        p, payload = self.run_json("batch", "add", "--port-start", "23000",
                                   "--server", "1.2.3.4")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(payload["data"]["failed"], 4)

    def test_batch_partial_exit5_and_all_requires_yes(self):
        self.run_json("node", "add", "shadowsocks", "--port", "21001",
                      "--tag", "shadowsocks01")
        p, payload = self.run_json("batch", "add", "--select", "anytls,shadowsocks",
                                   "--port-start", "24000", "--server", "1.2.3.4")
        self.assertEqual(p.returncode, 5)
        self.assertEqual(payload["data"]["succeeded"], 1)
        self.assertEqual(payload["data"]["failed"], 1)
        p, _ = self.run_json("batch", "add", "--all", "--dry-run")
        self.assertEqual(p.returncode, 0)  # dry-run 预览不需要 --yes
        p, payload = self.run_json("batch", "add", "--all")
        self.assertEqual(p.returncode, 2)
        self.assertIn("--yes", payload["error"])

    # ------------------------------------------------------------ config / endpoint / kernel / uninstall
    def test_config_check_backup_restore(self):
        self.run_json("node", "add", "shadowsocks", "--port", "21001", "--tag", "ss1")
        p, payload = self.run_json("config", "check")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(payload["data"]["ok"])
        p, payload = self.run_json("config", "backup", "--name", "snap1")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["files"], 1)
        p, _ = self.run_json("config", "backup", "--name", "snap1")
        self.assertEqual(p.returncode, 3)
        self.run_json("node", "del", "ss1", "--yes")
        p, _ = self.run_json("config", "restore", "snap1")
        self.assertEqual(p.returncode, 2)  # 无 --yes
        p, payload = self.run_json("config", "restore", "snap1", "--yes")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue((self.root / "config" / "shadowsocks-ss1.json").exists())
        p, _ = self.run_json("config", "restore", "ghost", "--yes")
        self.assertEqual(p.returncode, 4)

    def test_endpoint_wireguard_private_key_from_env(self):
        p, payload = self.run_json(
            "endpoint", "add", "wireguard", "--tag", "wg1",
            "--private-key-env", "WG_PRIV", "--peer-public-key", "peerpub=",
            "--address", "10.0.0.2/32", "--peer-endpoint", "1.2.3.4:51820",
            "--allowed-ips", "0.0.0.0/0",
            extra_env={"WG_PRIV": "super-secret-private-key="})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("super-secret", p.stdout)  # 私钥不回显
        cfg = json.loads((self.root / "config" / "endpoint-wg1.json").read_text())
        ep = cfg["endpoints"][0]
        self.assertEqual(ep["type"], "wireguard")
        self.assertEqual(ep["private_key"], "super-secret-private-key=")
        self.assertEqual(ep["peers"][0]["address"], "1.2.3.4")
        self.assertEqual(ep["peers"][0]["port"], 51820)
        p, payload = self.run_json("endpoint", "list")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(payload["data"]["count"], 1)
        self.assertNotIn("super-secret", p.stdout)
        # 缺私钥来源 → 用法错误
        p, _ = self.run_json("endpoint", "add", "wireguard", "--tag", "wg2",
                             "--peer-public-key", "x", "--address", "10.0.0.3/32",
                             "--peer-endpoint", "1.2.3.4:51820")
        self.assertEqual(p.returncode, 2)

    def test_kernel_status_and_rollback_missing(self):
        p, payload = self.run_json("kernel", "status")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["version"], "1.14.2")
        p, _ = self.run_json("kernel", "rollback")
        self.assertEqual(p.returncode, 4)


    def test_kernel_install_digest_backup_and_rollback(self):
        # 本地 HTTP 冒充 GitHub API + release tarball，验证 digest/备份/回滚
        import platform as _pf
        arch = "arm64" if _pf.machine().lower() in ("aarch64", "arm64") else "amd64"
        new_bin = FAKE_BIN.replace("1.14.2", "9.9.9")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, content in (("sing-box-9.9.9-linux-%s/sing-box" % arch, new_bin),
                                  ("sing-box-9.9.9-linux-%s/libcronet.so" % arch, "fake-lib")):
                info = tarfile.TarInfo(name)
                data = content.encode()
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        blob = buf.getvalue()
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
        asset = f"sing-box-9.9.9-linux-{arch}.tar.gz"
        holder = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path.endswith("/releases/tags/v9.9.9"):
                    body = json.dumps({"tag_name": "v9.9.9", "assets": [{
                        "name": asset, "digest": digest,
                        "browser_download_url": holder["base"] + "/dl/" + asset}]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                elif self.path.startswith("/dl/"):
                    body = blob
                    self.send_response(200)
                else:
                    self.send_response(404)
                    body = b"{}"
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        holder["base"] = f"http://127.0.0.1:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            p, payload = self.run_json(
                "kernel", "install", "--version", "9.9.9",
                extra_env={"SB_GITHUB_API_BASE": holder["base"]})
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue(payload["data"]["digest_verified"])
            self.assertEqual(payload["data"]["version"], "9.9.9")
            self.assertTrue((self.fakebin / "libcronet.so").is_file())
            prev = self.root / "backup" / "kernel-prev" / "sing-box"
            self.assertIn("1.14.2", prev.read_text())
            p, payload = self.run_json("kernel", "rollback")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(payload["data"]["version"], "1.14.2")
        finally:
            server.shutdown(); server.server_close()

    def test_uninstall_guards_and_purge(self):
        units = Path(self.env["SB_SYSTEMD_UNIT_DIR"])
        units.mkdir(parents=True)
        (units / "sing-box.service").write_text("[Unit]\n")
        self.root.mkdir(parents=True)
        (self.root / "marker").write_text("x")
        p, _ = self.run_json("uninstall")
        self.assertEqual(p.returncode, 2)  # 无 --force
        p, _ = self.run_json("uninstall", "--force", "--purge")
        self.assertEqual(p.returncode, 2)  # purge 无 --yes
        self.assertTrue(self.root.exists())
        p, payload = self.run_json("uninstall", "--force")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(payload["data"]["removed_unit"])
        self.assertFalse(payload["data"]["purged"])
        self.assertTrue(self.root.exists())
        p, payload = self.run_json("--yes", "uninstall", "--force", "--purge")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(payload["data"]["purged"])
        self.assertFalse(self.root.exists())


if __name__ == "__main__":
    unittest.main()
