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
            # 分享服务发现指向空目录: 本机若真装了公共分享服务,
            # uninstall 测试也绝不能吊销真实分享
            "SB_SHARE_REFRESH": "0",
            "SB_SHARE_ETC": str(Path(self.tmp.name) / "share-etc"),
            "SB_SHARE_PORT_FILE": str(Path(self.tmp.name) / "share-port"),
            "PATH": str(self.fakebin) + os.pathsep + os.environ["PATH"],
        }
        # SB_CONFIG_DIR 等故意不设，验证默认派生
        for k in ("SB_CONFIG_DIR", "SB_OUT_DIR", "SB_BACKUP_DIR",
                  "SB_SHARE_BASE_URL", "SB_SHARE_ADMIN_TOKEN",
                  "SB_SHARE_ADMIN_TOKEN_FILE"):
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

    def test_domain_is_sni_only_not_client_server(self):
        # --domain 只作 SNI/证书域名；客户端 server 必须是公网 IP 直连，
        # 域名（经 CDN）+ 非标端口公网连不通。隔离证书搜索走自签。
        empty = Path(self.tmp.name) / "no-certs"
        empty.mkdir()
        p, payload = self.run_json(
            "node", "add", "vless", "--port", "21022", "--tag", "vd1",
            "--domain", "origin.example.org",
            extra_env={"SB_CERT_SEARCH": str(empty)})
        self.assertEqual(p.returncode, 0, p.stderr)
        data = payload["data"]
        self.assertEqual(data["sni"], "origin.example.org")
        self.assertNotEqual(data["server"], "origin.example.org")
        client = json.loads(Path(data["client_file"]).read_text())
        ob = client["outbounds"][0]
        self.assertNotEqual(ob["server"], "origin.example.org")
        self.assertEqual(ob["tls"]["server_name"], "origin.example.org")
        self.assertTrue(any("仅用作 SNI" in w for w in data["warnings"]))

    def test_non_tls_node_meta_has_no_placeholder_sni(self):
        p, payload = self.run_json("node", "add", "shadowsocks",
                                   "--port", "21023", "--tag", "ssx",
                                   "--server", "1.2.3.4")
        self.assertEqual(p.returncode, 0, p.stderr)
        meta = json.loads(Path(payload["data"]["meta_file"]).read_text())
        self.assertEqual(meta["sni"], "")
        p, payload = self.run_json("node", "add", "snell",
                                   "--port", "21024", "--tag", "snx",
                                   "--server", "1.2.3.4")
        self.assertEqual(p.returncode, 0, p.stderr)
        meta = json.loads(Path(payload["data"]["meta_file"]).read_text())
        self.assertEqual(meta["sni"], "")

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
        # 再跑一遍：tag 自动避让已用（02 一套），不再重名全灭
        p, payload = self.run_json("batch", "add", "--port-start", "23000",
                                   "--server", "1.2.3.4")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["succeeded"], 4)
        self.assertEqual([i["tag"] for i in payload["data"]["plan"]],
                         ["reality02", "hysteria202", "anytls02",
                          "shadowsocks02"])

    def test_batch_partial_exit5_and_all_requires_yes(self):
        # anytls 带不存在的证书必失败，shadowsocks 不用证书成功 → 部分成功
        p, payload = self.run_json("batch", "add", "--select", "anytls,shadowsocks",
                                   "--port-start", "24000", "--server", "1.2.3.4",
                                   "--cert", "/nonexistent/cert.pem",
                                   "--key", "/nonexistent/key.pem")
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
        # 未装公共分享服务: 吊销跳过, 不报错
        self.assertEqual(payload["data"]["share_revoke_status"], "absent")
        self.assertEqual(payload["data"]["shares_revoked"], 0)
        self.assertTrue(self.root.exists())
        p, payload = self.run_json("--yes", "uninstall", "--force", "--purge")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(payload["data"]["purged"])
        self.assertFalse(self.root.exists())

    # ------------------------------------------------------------ uninstall 吊销分享
    def fake_share_server(self, tokens, fail_tokens=(), list_status=200):
        """假公共分享服务: 记录请求, list 只回给定 token, delete 可指定失败。"""
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, status, obj):
                body = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                seen.append(("GET", self.path, self.headers.get("Authorization")))
                if list_status != 200:
                    return self._reply(list_status, {"error": "boom"})
                self._reply(200, {"shares": [{"token": t} for t in tokens]})

            def do_DELETE(self):
                seen.append(("DELETE", self.path, self.headers.get("Authorization")))
                tok = self.path.split("/")[4].split("?")[0]
                if tok in fail_tokens:
                    return self._reply(500, {"error": "boom"})
                self._reply(200, {"deleted": True})

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        env = {"SB_SHARE_BASE_URL": f"http://127.0.0.1:{server.server_address[1]}",
               "SB_SHARE_ADMIN_TOKEN": "test-admin-token"}
        return seen, env

    def test_uninstall_revokes_only_singbox_shares(self):
        toks = ["a" * 32, "b" * 32]
        seen, env = self.fake_share_server(toks)
        self.root.mkdir(parents=True)
        p, payload = self.run_json("uninstall", "--force", extra_env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["share_revoke_status"], "revoked")
        self.assertEqual(payload["data"]["shares_revoked"], 2)
        self.assertEqual(payload["data"]["shares_revoke_failed"], 0)
        # 每个请求都只带 provider=sing-box 且带 admin 密钥: 碰不到 M/X 的分享
        self.assertEqual(seen[0][0], "GET")
        for _method, path, auth in seen:
            self.assertIn("provider=sing-box", path)
            self.assertEqual(auth, "Bearer test-admin-token")
        deleted = sorted(path.split("/")[4].split("?")[0]
                           for method, path, _a in seen if method == "DELETE")
        self.assertEqual(deleted, toks)
        self.assertNotIn("test-admin-token", p.stdout)  # 密钥不回显

    def test_uninstall_keep_shares_skips_revocation(self):
        seen, env = self.fake_share_server(["a" * 32])
        p, payload = self.run_json("uninstall", "--force", "--keep-shares",
                                   extra_env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["share_revoke_status"], "kept")
        self.assertEqual(seen, [])  # 一个请求都不发

    def test_uninstall_share_revoke_partial_exit5(self):
        seen, env = self.fake_share_server(["a" * 32, "b" * 32],
                                           fail_tokens={"b" * 32})
        self.root.mkdir(parents=True)
        (self.root / "marker").write_text("x")
        p, payload = self.run_json("--yes", "uninstall", "--force", "--purge",
                                   extra_env=env)
        self.assertEqual(p.returncode, 5)  # 有链接残留, 绝不假成功
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["data"]["share_revoke_status"], "partial")
        self.assertEqual(payload["data"]["shares_revoked"], 1)
        self.assertEqual(payload["data"]["shares_revoke_failed"], 1)
        self.assertTrue(payload["data"]["purged"])  # 卸载本身照常完成
        self.assertFalse(self.root.exists())

    def test_uninstall_share_list_failure_exit5(self):
        _seen, env = self.fake_share_server([], list_status=500)
        p, payload = self.run_json("uninstall", "--force", extra_env=env)
        self.assertEqual(p.returncode, 5)
        self.assertEqual(payload["data"]["share_revoke_status"], "failed")
        self.assertTrue(payload["data"]["share_revoke_error"])

    # ------------------------------------------------------------ share 包层 / set-endpoint
    def _fake_share_scripts(self):
        share_sh = Path(self.tmp.name) / "fake-share.sh"
        share_sh.write_text(
            "#!/bin/bash\n"
            "echo \"$*\" >> \"$SB_ROOT/share-argv.log\"\n"
            "case \"$1\" in\n"
            "  create) echo \"http://198.51.100.10:9443/share/"
            + "c" * 32 + "\" ;;\n"
            "  create-all) echo \"https://share.example.com/share/"
            + "d" * 32 + "\" ;;\n"
            "  regen-aggregate) exit 0 ;;\n"
            "  *) echo \"bad\" >&2; exit 1 ;;\n"
            "esac\n")
        share_client = Path(self.tmp.name) / "fake-share-client.py"
        share_client.write_text(
            "import json, sys\n"
            "assert sys.argv[1] == 'list'\n"
            "print(json.dumps([{'token': '" + "e" * 32 + "',"
            " 'meta': {'tag': 'v1'}, 'used_count': 0, 'max_uses': 1}]))\n")
        return {"SB_SHARE_SH": str(share_sh),
                "SB_SHARE_CLIENT": str(share_client),
                "SB_SHARE_REFRESH": "1"}

    def test_share_create_list_json_wrapper(self):
        env = self._fake_share_scripts()
        self.root.mkdir(parents=True, exist_ok=True)
        p, payload = self.run_json("share", "create", "v1", "--max-uses", "2",
                                   "--ttl-hours", "48", extra_env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["token"], "c" * 32)
        self.assertEqual(payload["data"]["ttl_hours"], 48)
        p, payload = self.run_json("share", "create-all", extra_env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["tag"], "all")
        self.assertEqual(payload["data"]["token"], "d" * 32)
        argv_log = (self.root / "share-argv.log").read_text()
        self.assertIn("create v1 2 48", argv_log)
        self.assertIn("create-all 1 24", argv_log)
        p, payload = self.run_json("share", "list", extra_env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["count"], 1)
        self.assertEqual(payload["data"]["provider"], "sing-box")

    def test_capabilities_declares_share_and_set_endpoint(self):
        p, payload = self.run_json("capabilities")
        self.assertEqual(p.returncode, 0, p.stderr)
        cmds = payload["data"]["commands"]
        self.assertTrue(cmds["share.create"]["supported"])
        self.assertTrue(cmds["server.node.set-endpoint"]["supported"])

    def test_node_set_endpoint_ws_only_client_artifact(self):
        env = self._fake_share_scripts()
        p, payload = self.run_json(
            "node", "add", "vless", "--port", "21012", "--tag", "v1",
            "--server", "198.51.100.10", "--domain", "origin.example.com",
            "--transport", "ws", "--path", "/ws")
        self.assertEqual(p.returncode, 0, p.stderr)
        cfg_file = Path(payload["data"]["config_file"])
        cfg_before = cfg_file.read_text()
        p, payload = self.run_json(
            "node", "set-endpoint", "--name", "v1",
            "--server", "tunnel.example.com", "--sni", "tunnel.example.com",
            "--port", "443", extra_env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        data = payload["data"]
        self.assertFalse(data["server_config_changed"])
        self.assertFalse(data["restarted"])
        self.assertEqual(data["share_refresh"]["status"], "ok")
        self.assertEqual(cfg_file.read_text(), cfg_before)  # inbound 不动
        client = json.loads((self.root / "out" / "sb_client-v1.json").read_text())
        ob = client["outbounds"][0]
        self.assertEqual(ob["server"], "tunnel.example.com")
        self.assertEqual(ob["server_port"], 443)
        self.assertEqual(ob["tls"]["server_name"], "tunnel.example.com")
        self.assertEqual(ob["transport"]["headers"]["Host"],
                         "tunnel.example.com")
        marker = json.loads((self.root / "out" / "sb_endpoint-v1.json").read_text())
        self.assertEqual(marker["port"], 443)

    def test_node_set_endpoint_refuses_non_tunnelable(self):
        p, _ = self.run_json("node", "add", "shadowsocks", "--port", "21013",
                             "--tag", "ss9", "--server", "198.51.100.10")
        self.assertEqual(p.returncode, 0)
        p, payload = self.run_json(
            "node", "set-endpoint", "--name", "ss9",
            "--server", "tunnel.example.com")
        self.assertEqual(p.returncode, 3)
        self.assertTrue(payload["data"]["unsupported"])
        p, payload = self.run_json(
            "node", "set-endpoint", "--name", "nope",
            "--server", "tunnel.example.com")
        self.assertEqual(p.returncode, 4)
        p, _ = self.run_json("node", "set-endpoint", "--name", "ss9",
                             "--server", "198.51.100.10")
        self.assertEqual(p.returncode, 2)  # IP 不是隧道域名

    def test_uninstall_share_admin_token_never_leaves_loopback(self):
        p, payload = self.run_json(
            "uninstall", "--force",
            extra_env={"SB_SHARE_BASE_URL": "http://203.0.113.10:9443",
                       "SB_SHARE_ADMIN_TOKEN": "test-admin-token"})
        self.assertEqual(p.returncode, 5)
        self.assertIn("非回环", payload["data"]["share_revoke_error"])


    # ------------------------------------------------------------ RN 6 点回归
    def _fake_share_sh(self):
        log = Path(self.tmp.name) / "share-calls.log"
        script = Path(self.tmp.name) / "fake-share.sh"
        script.write_text('#!/bin/sh\necho "$@" >> "%s"\nexit 0\n' % log)
        return {"SB_SHARE_REFRESH": "1", "SB_SHARE_SH": str(script)}, log

    def test_add_del_share_refresh_closeout(self):
        env, log = self._fake_share_sh()
        p, payload = self.run_json("node", "add", "shadowsocks", "--port",
                                   "21021", "--tag", "ss21",
                                   "--server", "198.51.100.10", extra_env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["share_refresh"]["status"], "ok")
        # 残留文件: endpoint/share_tag 标记删节点时一并清
        out = self.root / "out"
        (out / "sb_endpoint-ss21.json").write_text("{}")
        (out / "share_tag-ss21.txt").write_text("x")
        p, payload = self.run_json("node", "del", "ss21", "--yes", extra_env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["share_refresh"]["status"], "ok")
        self.assertFalse((out / "sb_endpoint-ss21.json").exists())
        self.assertFalse((out / "share_tag-ss21.txt").exists())
        calls = log.read_text().splitlines()
        self.assertEqual(calls, ["regen-aggregate", "revoke-tag ss21",
                                 "regen-aggregate"])

    def test_share_revoke_idempotent(self):
        env, log = self._fake_share_sh()
        for _ in range(2):
            p, payload = self.run_json("share", "revoke", "all", extra_env=env)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue(payload["data"]["revoked"])
        self.assertEqual(log.read_text().splitlines(),
                         ["revoke-tag all", "revoke-tag all"])

    def test_batch_dry_run_tag_avoids_used(self):
        p, _ = self.run_json("node", "add", "reality", "--port", "21022",
                             "--tag", "reality01", "--server", "198.51.100.10")
        self.assertEqual(p.returncode, 0, p.stderr)
        p, payload = self.run_json("batch", "add", "--select", "reality",
                                   "--dry-run")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(payload["data"]["plan"][0]["tag"], "reality02")

    def test_json_suffix_all_subcommands_and_capabilities(self):
        for args in (["status"], ["capabilities"], ["node", "list"],
                     ["batch", "list"], ["kernel", "status"],
                     ["config", "check"], ["endpoint", "list"]):
            p = self.run_cli(*args, "--json")
            payload = json.loads(p.stdout)
            self.assertIn("ok", payload, args)
        p, payload = self.run_json("capabilities")
        cmds = payload["data"]["commands"]
        self.assertGreaterEqual(len(cmds), 17)
        self.assertIn("share.revoke", cmds)

    def test_find_real_cert_prefers_fullchain(self):
        # cert.pem 叶证书无链 -> 真验签 unknown authority，必须选 fullchain
        import importlib.util
        spec = importlib.util.spec_from_file_location("sbcli_mod", SBCLI)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["sbcli_mod"] = mod
        spec.loader.exec_module(mod)
        base = Path(self.tmp.name) / "le" / "site.example.com"
        base.mkdir(parents=True)
        # 生成 CA + 叶证书 (issuer != subject 才算 trusted)
        def sh(*a):
            subprocess.run(a, check=True, capture_output=True)
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
           "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30",
           "-subj", "/CN=Test CA", "-keyout", str(base / "ca.key"),
           "-out", str(base / "ca.crt"))
        sh("openssl", "req", "-newkey", "ec", "-pkeyopt",
           "ec_paramgen_curve:prime256v1", "-nodes",
           "-subj", "/CN=site.example.com", "-keyout",
           str(base / "privkey.pem"), "-out", str(base / "leaf.csr"))
        (base / "ext.cnf").write_text(
            "subjectAltName=DNS:site.example.com\n")
        sh("openssl", "x509", "-req", "-in", str(base / "leaf.csr"),
           "-CA", str(base / "ca.crt"), "-CAkey", str(base / "ca.key"),
           "-CAcreateserial", "-days", "30", "-out", str(base / "cert.pem"),
           "-extfile", str(base / "ext.cnf"))
        (base / "fullchain.pem").write_text(
            (base / "cert.pem").read_text() + (base / "ca.crt").read_text())
        old = os.environ.get("SB_CERT_SEARCH")
        os.environ["SB_CERT_SEARCH"] = str(Path(self.tmp.name) / "le")
        try:
            found = mod.find_real_cert("site.example.com")
        finally:
            if old is None:
                os.environ.pop("SB_CERT_SEARCH", None)
            else:
                os.environ["SB_CERT_SEARCH"] = old
        self.assertIsNotNone(found)
        self.assertTrue(found[0].endswith("fullchain.pem"), found)
        self.assertEqual(found[2], "site.example.com")

if __name__ == "__main__":
    unittest.main()
