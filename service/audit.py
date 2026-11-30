"""审计日志：每次授予的入口、拒绝原因、会话结束位置都可按资料或站点追查。

日志是追加写的 JSONL（每行一个事件），同时保留内存索引便于查询。
日志只由服务内部写入，普通用户无法访问该文件（文件区域权限 0700，且日志放在文件区域之外的运行目录）。
"""

import json
import os
import threading


class AuditLog:
    GRANTED = "access_granted"          # 经入口授权通过
    DENIED = "access_denied"            # 经入口授权被拒（含原因）
    SESSION_OPEN = "session_open"       # 会话建立，记录明确允许的持续范围
    SESSION_READ = "session_read"       # 会话交付字节
    SESSION_BLOCKED = "session_blocked"  # 许可缩减后在服务端拦住未交付部分
    SESSION_CLOSED = "session_closed"   # 旧会话实际结束位置
    MOVE_PREVIEW = "move_preview"       # 移动预览
    MOVE_COMMIT = "move_commit"         # 原子移动生效
    MOVE_ROLLBACK = "move_rollback"     # 移动失败回滚
    STALE_PREVIEW = "stale_preview"     # 过期预览被拒发布
    ACL_CHANGE = "acl_change"           # 许可/成员/工单/到期例外调整
    FS_WRITE = "fs_write"               # 写入资料

    def __init__(self, path):
        self._path = path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        # 追加模式打开，演练重复运行时保留历史（清理由调用方显式删除运行目录）。
        self._fh = open(path, "a", encoding="utf-8")
        self._events = []

    def record(self, event_type, clock_ms, **fields):
        event = {"ts_ms": clock_ms, "type": event_type}
        for key, value in fields.items():
            event[key] = value
        line = json.dumps(event, ensure_ascii=False, sort_keys=True)
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._events.append(event)
        return event

    def query(self, material_id=None, site=None, event_type=None, user=None):
        """按资料/站点/事件类型/用户追查。site 按目录节点的站点标签匹配。"""
        out = []
        with self._lock:
            events = list(self._events)
        for event in events:
            if material_id is not None and event.get("material_id") != material_id:
                continue
            if user is not None and event.get("user") != user:
                continue
            if event_type is not None and event.get("type") != event_type:
                continue
            if site is not None and event.get("site") != site:
                continue
            out.append(event)
        return out

    def close(self):
        with self._lock:
            if not self._fh.closed:
                self._fh.close()
