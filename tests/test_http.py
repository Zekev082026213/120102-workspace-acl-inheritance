"""HTTP 层冒烟测试：真实起服务，经套接字完成全部访问路径。"""

import base64
import json
import tempfile
import unittest
import urllib.error
import urllib.request

from service.clock import VirtualClock
from service.server import serve
from service.setup import build_world


class HttpSmokeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="acl-svc-http-")
        self.clock = VirtualClock()
        self.httpd, self.svc = serve(self.tmp, clock=self.clock)
        self.world = build_world(self.svc)
        import threading
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        self.svc.close()

    def _req(self, method, path, user=None, body=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if user:
            req.add_header("X-User", user)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_full_flow_over_http(self):
        status, body = self._req("GET", "/file?path=" +
                                 urllib.request.quote(self.world["paths"]["safety"]), user="r1")
        self.assertEqual(status, 200)
        raw = base64.b64decode(body["content_base64"])
        self.assertEqual(raw, self.world["materials"]["mat-safety"])

        # 拒绝路径
        status, body = self._req("GET", "/file?path=" +
                                 urllib.request.quote(self.world["paths"]["safety"]), user="ops1")
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "entry_denied_group")

        # 读会话 + 续读（公告资料，便于用目录许可缩窄验证钉住续读）
        status, body = self._req("POST", "/sessions/open", user="r1",
                                 body={"path": self.world["paths"]["bulletin"], "pin": True})
        self.assertEqual(status, 200)
        token = body["session"]["token"]
        status, body = self._req("POST", "/sessions/read", body={"token": token, "length": 10})
        self.assertEqual(status, 200)
        self.assertEqual(body["delivered"], 10)

        # 管理员缩窄目录许可后，新请求被拒；钉住会话仍可续读完
        status, _ = self._req("POST", "/admin/acl", user="admin",
                              body={"node_id": "dir-ops", "groups": ["east"], "inherit": False})
        self.assertEqual(status, 200)
        status, body = self._req("GET", "/file?path=" +
                                 urllib.request.quote(self.world["paths"]["bulletin"]), user="r1")
        self.assertEqual(status, 403)
        status, body = self._req("POST", "/sessions/read", body={"token": token, "length": 9999})
        self.assertEqual(status, 200)
        status, body = self._req("GET", f"/session?token={token}")
        self.assertEqual(body["session"]["end_reason"], "eof")

        # 关单是资料级撤销：另开的受限资料会话会被收口
        status, body = self._req("POST", "/sessions/open", user="r2",
                                 body={"path": self.world["paths"]["safety"], "pin": True})
        self.assertEqual(status, 200)
        safety_token = body["session"]["token"]
        status, _ = self._req("POST", "/admin/ticket/close", user="admin",
                              body={"ticket_id": "ticket-778"})
        self.assertEqual(status, 200)
        status, body = self._req("POST", "/sessions/read",
                                 body={"token": safety_token, "length": 16})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "session_blocked")

        # 审计可按资料追查
        status, body = self._req("GET", "/audit?material_id=mat-public&type=session_closed")
        self.assertEqual(status, 200)
        self.assertTrue(body["events"])

        # 非管理员不能调用管理接口
        status, body = self._req("POST", "/admin/acl", user="ops1",
                                 body={"node_id": "dir-ops", "groups": ["west"]})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "admin_required")


if __name__ == "__main__":
    unittest.main()
