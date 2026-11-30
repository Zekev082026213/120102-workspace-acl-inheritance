"""会话单元测试：长读钉住范围、许可缩减拦截、独立路径续读、写入复核。"""

import tempfile
import unittest

from service.clock import VirtualClock
from service.core import FileService
from service.errors import Conflict, Denied
from service.setup import build_world


class SessionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="acl-svc-sess-")
        self.clock = VirtualClock()
        self.svc = FileService(self.tmp, clock=self.clock)
        self.world = build_world(self.svc)
        self.p = self.world["paths"]

    def tearDown(self):
        self.svc.close()

    def test_pinned_long_read_survives_entry_shrink(self):
        # r1 在公告上建立钉住的长读（公告范围含 audit）。
        sess = self.svc.open_read_session("r1", self.p["bulletin"], pin=True)
        token = sess["token"]
        first, _ = self.svc.read_session(token, 10)
        self.assertEqual(len(first), 10)
        # 管理员在 dir-ops 上阻断继承并只留 east：r1 的 audit 活授权立即失效。
        self.svc.set_directory_acl("admin", "dir-ops", groups=["east"], inherit=False)
        # 此时新的活请求被拒，但钉住会话仍可续读完。
        from service.errors import Denied
        with self.assertRaises(Denied) as cm:
            self.svc.read_file("r1", self.p["bulletin"])
        self.assertEqual(cm.exception.code, "entry_denied_group")
        rest_parts = []
        while True:
            try:
                chunk, sess = self.svc.read_session(token, 32)
            except Conflict:
                break
            rest_parts.append(chunk)
            if not chunk:
                break
        delivered = first + b"".join(rest_parts)
        self.assertEqual(delivered, self.world["materials"]["mat-public"])
        self.assertEqual(sess["status"], "closed")
        self.assertEqual(sess["end_reason"], "eof")

    def test_pinned_principal_exception_survives_group_removal(self):
        # 在 dir-ops 上给 r1 个人到期例外；移走其 audit 团队后，钉住会话靠例外快照续读。
        # 公告资料范围含 audit，个人例外放行该用户的当前团队，钉住时把例外作为依据快照。
        now = self.svc.clock.now_ms()
        self.svc.add_exception("admin", "dir-ops", until_ms=now + 30 * 60_000,
                               principal="r1", allow=True)
        sess = self.svc.open_read_session("r1", self.p["bulletin"], pin=True)
        token = sess["token"]
        self.assertTrue(sess["pinned_principal_exceptions"])
        first, _ = self.svc.read_session(token, 10)
        self.assertEqual(len(first), 10)
        self.svc.remove_group_membership("admin", "r1", "audit")
        # 个人例外仍在：新会话也能凭例外通过入口与资料范围。
        fresh = self.svc.open_read_session("r1", self.p["bulletin"])
        self.svc.close_session(fresh["token"])
        # 钉住会话的个人例外依据在到期前仍有效，剩余字节继续交付。
        chunk, sess2 = self.svc.read_session(token, 9999)
        self.assertTrue(chunk)
        self.assertEqual(sess2["status"], "closed")
        self.assertEqual(sess2["end_reason"], "eof")
        # 时钟越过例外到期点后，新请求被拒且原因标注为例外到期。
        self.svc.clock.advance(minutes=31)
        from service.errors import Denied
        with self.assertRaises(Denied) as cm:
            self.svc.open_read_session("r1", self.p["bulletin"])
        self.assertEqual(cm.exception.code, "entry_exception_expired")
        self.svc.state.upsert_user("r1", ["audit"])

    def test_unpinned_session_is_blocked_on_shrink(self):
        sess = self.svc.open_read_session("r1", self.p["safety"], pin=False)
        token = sess["token"]
        first, _ = self.svc.read_session(token, 16)
        self.assertEqual(len(first), 16)
        # 关单 = 资料许可缩减；未钉住会话的未交付部分在服务端被拦。
        self.svc.close_ticket("admin", "ticket-778")
        with self.assertRaises(Denied) as cm:
            self.svc.read_session(token, 32)
        self.assertEqual(cm.exception.code, "session_blocked")
        self.assertEqual(cm.exception.detail["end_offset"], 16)
        ended = self.svc.sessions.get(token)
        self.assertEqual(ended["status"], "closed")
        self.assertTrue(ended["end_reason"].startswith("blocked:"))

    def test_independent_path_remains_after_entry_removed(self):
        # r2 经兼容入口 Current 读排班；随后撤销该兼容入口，真实根路径仍合法可读。
        data_alias, ctx = self.svc.read_file("r2", self.p["current_schedule"])
        self.assertEqual(ctx["entry_id"], "entry-current")
        self.svc.remove_entry("admin", "entry-current")
        with self.assertRaises(Exception):
            self.svc.read_file("r2", self.p["current_schedule"])
        data_real, ctx2 = self.svc.read_file("r2", self.p["schedule"])
        self.assertIsNone(ctx2["entry_id"])
        self.assertEqual(data_alias, data_real)

    def test_write_session_rechecks_permission(self):
        sess = self.svc.open_write_session("r1", self.p["safety"])
        n = self.svc.write_session(sess["token"], b"\nappend-1\n")
        self.assertGreater(n, 0)
        self.svc.close_ticket("admin", "ticket-778")
        with self.assertRaises(Denied) as cm:
            self.svc.write_session(sess["token"], b"should-not-land")
        self.assertEqual(cm.exception.code, "write_blocked")
        # 被拦的字节确实没有落盘。
        on_disk = self.svc.state.read_file_bytes("file-safety")
        self.assertNotIn(b"should-not-land", on_disk)
        self.assertIn(b"append-1", on_disk)


if __name__ == "__main__":
    unittest.main()
