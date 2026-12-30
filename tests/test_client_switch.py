"""菜单 20 / client.sh switch 回归: 分组内节点必须逐级 PUT。

分组结构 PROXY -> SB(组) -> 节点 时, 直接 PUT PROXY=节点 会被
sing-box Clash API 拒 (HTTP 400 not found)。正确顺序:
先 PUT SB=节点, 再 PUT PROXY=SB。AUTO/组名直属 PROXY 时一步;
平铺时节点直属 PROXY 一步; 不存在的 tag 不发任何 PUT 且非零退出。
"""
import json
import os
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

REPO = os.path.join(os.path.dirname(__file__), "..")
CLIENT_SH = os.path.join(REPO, "src", "client", "client.sh")

GROUPED = {"proxies": {
    "PROXY": {"type": "Selector", "now": "AUTO", "all": ["SB", "AUTO"]},
    "SB": {"type": "Selector", "now": "node-a",
           "all": ["node-a", "node-b"]},
    "AUTO": {"type": "URLTest", "now": "node-a",
             "all": ["node-a", "node-b"]},
    "node-a": {"type": "Vless"},
    "node-b": {"type": "Vless"},
}}
FLAT = {"proxies": {
    "PROXY": {"type": "Selector", "now": "AUTO",
              "all": ["node-a", "node-b", "AUTO"]},
    "AUTO": {"type": "URLTest", "now": "node-a",
             "all": ["node-a", "node-b"]},
    "node-a": {"type": "Vless"},
    "node-b": {"type": "Vless"},
}}
# 分发/聚合配置顶层 selector 不叫 PROXY 时也应能切
RENAMED = {"proxies": {
    "GLOBAL": {"type": "Selector", "now": "AUTO", "all": ["grp1", "AUTO"]},
    "grp1": {"type": "Selector", "now": "node-a", "all": ["node-a"]},
    "AUTO": {"type": "URLTest", "now": "node-a", "all": ["node-a"]},
    "node-a": {"type": "Vless"},
}}


class MockClash:
    def __init__(self, payload):
        self.payload = payload
        self.puts = []  # [(selector, name)] 按到达顺序
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = json.dumps(outer.payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self):
                n = int(self.headers.get("Content-Length") or 0)
                name = json.loads(self.rfile.read(n) or b"{}").get("name")
                sel = unquote(self.path.rsplit("/", 1)[-1])
                outer.puts.append((sel, name))
                # 模拟内核: name 不在 selector 成员里 -> 400
                members = (outer.payload["proxies"].get(sel) or {}).get("all")
                code = 204 if members and name in members else 400
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever,
                                       daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.srv.shutdown(); self.srv.server_close()


def run_switch(port, tag):
    with tempfile.TemporaryDirectory() as root:
        conf = os.path.join(root, "conf")
        os.makedirs(conf)
        with open(os.path.join(conf, "01-clash.json"), "w") as fh:
            json.dump({"experimental": {"clash_api": {
                "external_controller": "127.0.0.1:%d" % port}}}, fh)
        env = dict(os.environ)
        env.update({"CLIENT_ROOT": root, "CLIENT_CONF": conf,
                    "CLASH_SECRET_FILE": os.path.join(root, ".no-secret")})
        for k in list(env):
            if k.lower().endswith("_proxy"):
                del env[k]
        return subprocess.run(
            ["bash", CLIENT_SH, "switch", tag],
            capture_output=True, text=True, env=env, timeout=30)


class TestSwitch(unittest.TestCase):
    def test_grouped_node_puts_group_then_proxy(self):
        with MockClash(GROUPED) as api:
            r = run_switch(api.port, "node-b")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(api.puts, [("SB", "node-b"), ("PROXY", "SB")])

    def test_auto_direct_member_single_put(self):
        with MockClash(GROUPED) as api:
            r = run_switch(api.port, "AUTO")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(api.puts, [("PROXY", "AUTO")])

    def test_group_name_direct_member_single_put(self):
        with MockClash(GROUPED) as api:
            r = run_switch(api.port, "SB")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(api.puts, [("PROXY", "SB")])

    def test_flat_node_single_put(self):
        with MockClash(FLAT) as api:
            r = run_switch(api.port, "node-a")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(api.puts, [("PROXY", "node-a")])

    def test_renamed_root_selector(self):
        with MockClash(RENAMED) as api:
            r = run_switch(api.port, "node-a")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(api.puts, [("grp1", "node-a"), ("GLOBAL", "grp1")])

    def test_unknown_tag_no_put_nonzero(self):
        with MockClash(GROUPED) as api:
            r = run_switch(api.port, "no-such-node")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(api.puts, [])
        self.assertIn("no-such-node", r.stderr)


if __name__ == "__main__":
    unittest.main()
