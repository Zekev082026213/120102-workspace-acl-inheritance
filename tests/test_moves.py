"""移动引擎单元测试：预览、唯一入口丧失、过期预览、回滚、原子性、资料身份不变。"""

import tempfile
import unittest

from service.clock import VirtualClock
from service.core import FileService
from service.errors import Conflict, Denied
from service.setup import build_world


class MoveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="acl-svc-move-")
        self.clock = VirtualClock()
        self.svc = FileService(self.tmp, clock=self.clock)
        self.world = build_world(self.svc)
        self.p = self.world["paths"]

    def tearDown(self):
        self.svc.close()

    def test_preview_reports_inaccessible_and_sole_entry_loss(self):
        # 把 ops 目录（公告资料在此，靠继承获得许可）移到只允许 west 的 West 根下，
        # 不保留任何旧入口：east/audit 读者对公告将失去全部合法入口。
        report, token = self.svc.plan_move(
            "admin", [{"node": "dir-ops", "new_parent": "root-west"}],
            keep_entries=[],
            new_entries=[{"id": "entry-ops-west-p", "target": "dir-ops",
                          "name": "WestOpsP", "groups": ["west"]}])
        self.assertTrue(report["inaccessible_paths"])
        losers = {(x["user"], x["material_id"]) for x in report["lost_access"]}
        # 公告原本对 r1/r2/ops1 都开放，移动后全部丧失。
        self.assertIn(("r1", "mat-public"), losers)
        self.assertIn(("r2", "mat-public"), losers)
        self.assertIn(("ops1", "mat-public"), losers)
        sole = {(x["user"], x["material_id"]) for x in report["sole_entry_losers"]}
        self.assertIn(("r1", "mat-public"), sole)
        for row in report["sole_entry_losers"]:
            if row["material_id"] == "mat-public":
                self.assertEqual(row["before_paths"],
                                 ["/root-east/ops/bulletin.txt"])
                self.assertEqual(row["after_paths"], [])

    def test_stale_preview_rejected_after_membership_change(self):
        _, token = self.svc.plan_move(
            "admin", [{"node": "dir-handoff", "new_parent": "root-west"}],
            keep_entries=["entry-current"])
        # 预览后组员调整 -> 修订号推进。
        self.svc.remove_group_membership("admin", "r2", "audit")
        with self.assertRaises(Conflict) as cm:
            self.svc.commit_move("admin", token)
        self.assertEqual(cm.exception.code, "stale_preview")
        # 重新预览后可以提交（新入口 id 与前一个已丢弃预览区分开）。
        report2, token2 = self.svc.plan_move(
            "admin", [{"node": "dir-handoff", "new_parent": "root-west"}],
            keep_entries=["entry-current"],
            new_entries=[{"id": "entry-hw", "target": "dir-handoff",
                          "name": "WestHandoff", "groups": ["west", "audit"]}])
        result = self.svc.commit_move("admin", token2)
        self.assertEqual(result["plan_id"], report2["plan_id"])

    def test_move_keeps_material_identity_and_content(self):
        before = self.svc.state.read_file_bytes("file-safety")
        report, token = self.svc.plan_move(
            "admin", [{"node": "dir-handoff", "new_parent": "root-west"}],
            keep_entries=["entry-current"],
            new_entries=[{"id": "entry-hw", "target": "dir-handoff",
                          "name": "WestHandoff", "groups": ["west", "audit"]}])
        self.svc.commit_move("admin", token)
        # 物理路径变了，资料编号与字节不变。
        node = self.svc.state.nodes["file-safety"]
        self.assertEqual(node["material_id"], "mat-safety")
        self.assertTrue(self.svc.state.fs_path("file-safety")
                        .startswith(self.tmp + "/files/root-west"))
        after = self.svc.state.read_file_bytes("file-safety")
        self.assertEqual(before, after)
        # 兼容入口 Current 保留并仍指向同一份资料。
        data, ctx = self.svc.read_file("r2", "/Current/restricted/safety-evidence.txt")
        self.assertEqual(data, before)
        self.assertEqual(ctx["entry_id"], "entry-current")
        # 旧真实路径已不存在。
        from service.errors import NotFound
        with self.assertRaises(NotFound):
            self.svc.read_file("r2", self.p["safety"])

    def test_restricted_scope_does_not_become_public_after_move(self):
        # 移动到 west 根并给 west 开入口：safety 的资料范围仍只有 audit，west 读不到。
        _, token = self.svc.plan_move(
            "admin", [{"node": "dir-handoff", "new_parent": "root-west"}],
            keep_entries=["entry-current"],
            new_entries=[{"id": "entry-hw", "target": "dir-handoff",
                          "name": "WestHandoff", "groups": ["west", "audit"]}])
        self.svc.commit_move("admin", token)
        with self.assertRaises(Denied) as cm:
            self.svc.read_file("ops2", "/WestHandoff/restricted/safety-evidence.txt")
        self.assertEqual(cm.exception.code, "material_scope_denied")
        # audit 经新入口仍可读。
        data, _ = self.svc.read_file("r2", "/WestHandoff/restricted/safety-evidence.txt")
        self.assertEqual(data, self.world["materials"]["mat-safety"])

    def test_rollback_on_failure_keeps_old_tree(self):
        old_parent = self.svc.state.nodes["dir-handoff"]["parent"]
        old_path = self.svc.state.fs_path("dir-handoff")
        _, token = self.svc.plan_move(
            "admin", [{"node": "dir-handoff", "new_parent": "root-west"}])

        # 注入第二步失败：reparent 成功后让 persist 抛错，触发回滚。
        original_persist = self.svc.state.persist
        calls = {"n": 0}

        def flaky_persist():
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("injected disk fault")
            return original_persist()

        self.svc.state.persist = flaky_persist
        with self.assertRaises(Conflict) as cm:
            self.svc.commit_move("admin", token)
        self.assertEqual(cm.exception.code, "move_rolled_back")
        self.svc.state.persist = original_persist
        # 树与物理目录都回到移动前。
        self.assertEqual(self.svc.state.nodes["dir-handoff"]["parent"], old_parent)
        self.assertEqual(self.svc.state.fs_path("dir-handoff"), old_path)
        import os
        self.assertTrue(os.path.isdir(old_path))
        data, _ = self.svc.read_file("r2", self.p["current_schedule"])
        self.assertEqual(data, self.world["materials"]["mat-schedule"])

    def test_interdependent_move_is_one_revision(self):
        _, token = self.svc.plan_move(
            "admin",
            [{"node": "dir-handoff", "new_parent": "root-west"},
             {"node": "dir-manual", "new_parent": "root-east"}],
            keep_entries=["entry-current", "entry-manual-alias"])
        rev_before = self.svc.state.meta["revision"]
        result = self.svc.commit_move("admin", token)
        self.assertEqual(result["revision"], rev_before + 1)
        self.assertEqual(self.svc.state.nodes["dir-handoff"]["parent"], "root-west")
        self.assertEqual(self.svc.state.nodes["dir-manual"]["parent"], "root-east")


if __name__ == "__main__":
    unittest.main()
