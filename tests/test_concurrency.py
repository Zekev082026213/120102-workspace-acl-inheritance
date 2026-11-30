"""并发测试：移动提交期间多读者不会读到矛盾版本，且锁不会死锁。"""

import tempfile
import threading
import unittest

from service.clock import VirtualClock
from service.core import FileService
from service.errors import Denied, NotFound
from service.setup import build_world


class ConcurrencyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="acl-svc-conc-")
        self.clock = VirtualClock()
        self.svc = FileService(self.tmp, clock=self.clock)
        self.world = build_world(self.svc)
        self.errors = []

    def tearDown(self):
        self.svc.close()

    def test_readers_never_see_inconsistent_tree(self):
        expected = self.world["materials"]["mat-safety"]
        stop = threading.Event()

        def reader(user, path, expected_data):
            while not stop.is_set():
                try:
                    data, _ = self.svc.read_file(user, path)
                    if data != expected_data:
                        self.errors.append(f"{user} 读到不一致内容")
                except (Denied, NotFound):
                    # 移动后旧路径消失或入口许可变化属预期；但绝不能返回错误字节。
                    pass
                except Exception as exc:  # 其它异常才算缺陷
                    self.errors.append(f"{user} 意外异常: {exc!r}")

        threads = [
            threading.Thread(target=reader,
                             args=("r1", self.world["paths"]["safety"], expected)),
            threading.Thread(target=reader,
                             args=("r2", self.world["paths"]["current_safety"], expected)),
            threading.Thread(target=reader,
                             args=("ops1", self.world["paths"]["schedule"],
                                   self.world["materials"]["mat-schedule"])),
        ]
        for t in threads:
            t.start()

        # 连续做若干次移动-移回，每次都重新预览（修订号会变）。
        for _ in range(5):
            _, token = self.svc.plan_move(
                "admin", [{"node": "dir-handoff", "new_parent": "root-west"}],
                keep_entries=["entry-current"])
            self.svc.commit_move("admin", token)
            _, token = self.svc.plan_move(
                "admin", [{"node": "dir-handoff", "new_parent": "root-east"}],
                keep_entries=["entry-current"])
            self.svc.commit_move("admin", token)

        stop.set()
        for t in threads:
            t.join(timeout=10)
            self.assertFalse(t.is_alive(), "出现死锁，读者线程未退出")
        self.assertEqual(self.errors, [])

        # 最终树仍一致：资料身份与字节不变。
        self.assertEqual(self.svc.state.read_file_bytes("file-safety"), expected)
        self.assertEqual(self.svc.state.nodes["file-safety"]["material_id"], "mat-safety")


if __name__ == "__main__":
    unittest.main()
