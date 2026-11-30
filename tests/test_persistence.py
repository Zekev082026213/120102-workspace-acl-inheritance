"""持久化恢复与入口完整性测试。"""

import os
import tempfile
import unittest

from service.clock import VirtualClock
from service.core import FileService
from service.errors import Conflict, Denied
from service.setup import build_world


class PersistenceTest(unittest.TestCase):
    def test_state_survives_service_restart(self):
        tmp = tempfile.mkdtemp(prefix="acl-svc-persist-")
        clock = VirtualClock()
        svc = FileService(tmp, clock=clock)
        world = build_world(svc)
        before = svc.state.read_file_bytes("file-safety")
        svc.close()

        # 重新打开同一运行目录：节点、许可、入口、资料、工单全部从磁盘恢复。
        svc2 = FileService(tmp, clock=clock)
        self.assertEqual(svc2.state.read_file_bytes("file-safety"), before)
        data, ctx = svc2.read_file("r1", world["paths"]["safety"])
        self.assertEqual(ctx["material_id"], "mat-safety")
        with self.assertRaises(Denied):
            svc2.read_file("ops1", world["paths"]["safety"])
        # 兼容入口也恢复
        data2, ctx2 = svc2.read_file("r2", world["paths"]["current_schedule"])
        self.assertEqual(ctx2["entry_id"], "entry-current")
        self.assertEqual(data2, svc2.state.read_file_bytes("file-schedule"))
        svc2.close()

    def test_file_area_is_owner_only(self):
        tmp = tempfile.mkdtemp(prefix="acl-svc-mode-")
        svc = FileService(tmp)
        build_world(svc)
        mode = os.stat(tmp).st_mode & 0o777
        files_mode = os.stat(os.path.join(tmp, "files")).st_mode & 0o777
        self.assertEqual(mode, 0o700)
        self.assertIn(files_mode, (0o700, 0o755))  # files 子目录由 makedirs 建立
        svc.close()

    def test_entry_target_must_exist(self):
        tmp = tempfile.mkdtemp(prefix="acl-svc-entry-")
        svc = FileService(tmp, clock=VirtualClock())
        build_world(svc)
        from service.errors import NotFound
        with self.assertRaises(NotFound):
            svc.state.add_entry("entry-bad", "dir-no-such", "Bad", ["east"])
        svc.close()

    def test_parent_cycle_is_guarded(self):
        tmp = tempfile.mkdtemp(prefix="acl-svc-cycle-")
        svc = FileService(tmp, clock=VirtualClock())
        build_world(svc)
        # 手工构造父关系环，fs_path 必须明确报错而不是无限递归。
        svc.state.nodes["root-east"]["parent"] = "dir-restricted"
        with self.assertRaises(Conflict) as cm:
            svc.state.fs_path("root-east")
        self.assertEqual(cm.exception.code, "tree_cycle")
        svc.close()

    def test_cannot_move_node_into_own_subtree(self):
        tmp = tempfile.mkdtemp(prefix="acl-svc-subtree-")
        svc = FileService(tmp, clock=VirtualClock())
        build_world(svc)
        with self.assertRaises(Conflict) as cm:
            svc.plan_move("admin",
                          [{"node": "root-east", "new_parent": "dir-restricted"}])
        self.assertEqual(cm.exception.code, "move_into_subtree")
        svc.close()

    def test_rollback_does_not_leave_alternative_entry_bypassing_scope(self):
        """失败事务中新建的备选入口必须随回滚撤销，不能临时旁路资料范围。"""
        tmp = tempfile.mkdtemp(prefix="acl-svc-rb-entry-")
        svc = FileService(tmp, clock=VirtualClock())
        world = build_world(svc)
        _, token = svc.plan_move(
            "admin", [{"node": "dir-handoff", "new_parent": "root-west"}],
            keep_entries=["entry-current"],
            new_entries=[{"id": "entry-temp-west", "target": "dir-handoff",
                          "name": "TempWest", "groups": ["west", "audit"]}])

        original_persist = svc.state.persist
        calls = {"n": 0}

        def flaky():
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("injected fault")
            return original_persist()

        svc.state.persist = flaky
        with self.assertRaises(Conflict) as cm:
            svc.commit_move("admin", token)
        self.assertEqual(cm.exception.code, "move_rolled_back")
        svc.state.persist = original_persist

        # 备选入口不存在；旧路径与旧入口仍按原资料范围工作。
        self.assertNotIn("entry-temp-west", svc.state.entries)
        with self.assertRaises(Exception):
            svc.read_file("ops2", "/TempWest/schedule.txt")
        data, _ = svc.read_file("r2", world["paths"]["current_schedule"])
        self.assertEqual(data, svc.state.read_file_bytes("file-schedule"))
        # west 仍无法借任何残留入口读到 audit 专属受限资料。
        with self.assertRaises(Denied):
            svc.read_file("ops2", world["paths"]["current_safety"])
        svc.close()


if __name__ == "__main__":
    unittest.main()
