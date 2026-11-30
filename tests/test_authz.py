"""授权核心单元测试：继承、阻断、到期例外、资料范围、工单、兼容入口。"""

import tempfile
import unittest

from service.authz import check_read
from service.clock import VirtualClock
from service.core import FileService
from service.errors import Denied, NotFound
from service.setup import build_world


class AuthzTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="acl-svc-authz-")
        self.clock = VirtualClock()
        self.svc = FileService(self.tmp, clock=self.clock)
        self.world = build_world(self.svc)
        self.p = self.world["paths"]

    def tearDown(self):
        self.svc.close()

    def test_entry_and_scope_must_both_allow(self):
        # east 运营经真实路径读排班：入口与资料范围都放行。
        data, ctx = self.svc.read_file("ops1", self.p["schedule"])
        self.assertEqual(ctx["material_id"], "mat-schedule")
        self.assertTrue(data)
        # west 读 East 手册路径：入口即拒（west 不在 East 根许可）。
        with self.assertRaises(Denied) as cm:
            self.svc.read_file("ops2", self.p["schedule"])
        self.assertEqual(cm.exception.code, "entry_denied_group")
        # east 读 West 手册：入口拒绝；即使路径可达，资料范围也只给 west。
        with self.assertRaises(Denied):
            self.svc.read_file("ops1", self.p["handbook"])

    def test_block_inheritance_stops_ancestor_groups(self):
        # restricted 阻断继承，只有 audit 能进；east 运营被拦在目录外。
        with self.assertRaises(Denied) as cm:
            self.svc.read_file("ops1", self.p["safety"])
        self.assertEqual(cm.exception.code, "entry_denied_group")
        # audit 可读受限资料（工单仍开放）。
        data, ctx = self.svc.read_file("r1", self.p["safety"])
        self.assertEqual(ctx["material_id"], "mat-safety")

    def test_material_scope_independent_of_path(self):
        # bulletin 的资料范围含 west，但文件物理位于 East 站；west 入口不通所以仍拒。
        with self.assertRaises(Denied) as cm:
            self.svc.read_file("ops2", self.p["bulletin"])
        self.assertEqual(cm.exception.code, "entry_denied_group")
        # 反过来：给 west 开一个指向 ops 的兼容入口后，资料范围本身允许 west，立刻可读。
        self.svc.state.add_entry("entry-westops", "dir-ops", "WestOps", groups=["west"])
        data, _ = self.svc.read_file("ops2", "/WestOps/bulletin.txt")
        self.assertEqual(data, self.world["materials"]["mat-public"])

    def test_expiring_exception(self):
        # 团队到期例外：给 r1 临时的 east 团队例外（在 handoff 上），30 分钟后到期。
        now = self.clock.now_ms()
        self.svc.add_exception("admin", "dir-handoff", until_ms=now + 30 * 60_000,
                               group="east", allow=True)
        # r1 本属 audit，例外到期与否都能读；改测 r2 被临时移除 audit 后靠例外续权。
        self.svc.remove_group_membership("admin", "r2", "audit")
        with self.assertRaises(Denied):
            self.svc.read_file("r2", self.p["schedule"])
        # 给 r2 一个个人例外即可通行。
        self.svc.add_exception("admin", "dir-handoff", until_ms=now + 30 * 60_000,
                               principal="r2", allow=True)
        data, _ = self.svc.read_file("r2", self.p["schedule"])
        self.assertTrue(data)
        # 到期后：个人例外失效且无任何团队，拒绝原因标注为例外到期。
        self.clock.advance(minutes=31)
        with self.assertRaises(Denied) as cm:
            self.svc.read_file("r2", self.p["schedule"])
        self.assertEqual(cm.exception.code, "entry_exception_expired")

    def test_ticket_close_revokes_restricted_material(self):
        self.svc.close_ticket("admin", "ticket-778")
        with self.assertRaises(Denied) as cm:
            self.svc.read_file("r1", self.p["safety"])
        self.assertEqual(cm.exception.code, "ticket_closed")
        # 同目录下若有非受限资料，入口仍有效（工单只绑定该资料）。
        self.svc.state.register_material("mat-note", ["audit"])
        self.svc.state.create_file(
            "file-note", "dir-restricted", "note.txt", "mat-note", b"note")
        data, _ = self.svc.read_file("r2", "/root-east/handoff/restricted/note.txt")
        self.assertEqual(data, b"note")

    def test_compat_entry_uses_own_entry_permissions(self):
        # Current 入口给 east/audit；west 用该入口被入口许可拒绝。
        with self.assertRaises(Denied) as cm:
            self.svc.read_file("ops2", self.p["current_schedule"])
        self.assertEqual(cm.exception.code, "entry_denied_group")
        # audit 经兼容入口读到同一份资料（稳定 material_id，物理文件未复制）。
        data, ctx = self.svc.read_file("r2", self.p["current_schedule"])
        self.assertEqual(ctx["material_id"], "mat-schedule")
        self.assertEqual(ctx["entry_id"], "entry-current")

    def test_unknown_path(self):
        with self.assertRaises(NotFound):
            check_read(self.svc.state, "ops1", "/root-east/nope.txt", self.clock.now_ms())


if __name__ == "__main__":
    unittest.main()
