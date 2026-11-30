"""服务门面：把状态、授权、会话、移动、审计编排在统一的锁与修订规则下。

所有管理员变更（团队许可、阻断继承、到期例外、成员、工单、入口撤销）都推进修订号，
从而让此前发出的移动预览立即过期。
"""

from .audit import AuditLog
from .authz import access_index, check_read
from .clock import VirtualClock
from .errors import Denied
from .moves import MoveEngine
from .rwlock import RWLock
from .sessions import SessionStore
from .state import StateStore


class FileService:
    def __init__(self, run_dir, clock=None):
        self.clock = clock or VirtualClock()
        self.state = StateStore(run_dir)
        self.audit = AuditLog(self.state.run_dir + "/audit.log.jsonl")
        self.lock = RWLock()
        self.sessions = SessionStore(self.state, self.clock, self.audit)
        self.moves = MoveEngine(self.state, self.clock, self.audit, self.lock)

    def _require_admin(self, user):
        rec = self.state.users.get(user)
        if not rec or not rec.get("admin"):
            raise Denied("admin_required", f"用户 {user} 不是管理员")

    # ---------- 读路径（用户面） ----------
    def read_file(self, user, path, length=None):
        with self.lock.reading():
            ctx = check_read(self.state, user, path, self.clock.now_ms())
            data = self.state.read_file_bytes(ctx["node_id"])
            self.audit.record(AuditLog.GRANTED, self.clock.now_ms(), user=user,
                              material_id=ctx["material_id"], site=ctx["site"],
                              path=path, entry_id=ctx["entry_id"],
                              effective_groups=ctx["effective_groups"], bytes=len(data))
            return data, ctx

    def deny_read(self, user, path, reason_code, message):
        node_id = None
        material_id = None
        try:
            from .authz import resolve_path
            node_id, _, _, _ = resolve_path(self.state, path)
            material_id = self.state.nodes[node_id].get("material_id")
        except Exception:
            pass
        self.audit.record(AuditLog.DENIED, self.clock.now_ms(), user=user, path=path,
                          material_id=material_id, reason=reason_code, message=message)

    # ---------- 会话 ----------
    def open_read_session(self, user, path, pin=False):
        with self.lock.reading():
            return self.sessions.open_read(user, path, pin_allow_to_close=pin)

    def read_session(self, token, length):
        with self.lock.reading():
            return self.sessions.read(token, length)

    def close_session(self, token):
        return self.sessions.close(token)

    def open_write_session(self, user, path):
        with self.lock.reading():
            return self.sessions.open_write(user, path)

    def write_session(self, token, data, append=True):
        with self.lock.reading():
            return self.sessions.write(token, data, append=append)

    # ---------- 管理员：许可与成员 ----------
    def set_directory_acl(self, admin, node_id, groups=None, inherit=None):
        self._require_admin(admin)
        with self.lock.writing():
            rec = self.state.set_acl(node_id, groups=groups, inherit=inherit)
            self.state.bump_revision()
            self.state.persist()
            self.audit.record(AuditLog.ACL_CHANGE, self.clock.now_ms(), user=admin,
                              node_id=node_id, change="set_acl", groups=groups, inherit=inherit,
                              revision=self.state.meta["revision"])
            return rec

    def add_exception(self, admin, node_id, until_ms, principal=None, group=None, allow=True):
        self._require_admin(admin)
        with self.lock.writing():
            self.state.add_exception(node_id, until_ms, principal, group, allow)
            self.state.bump_revision()
            self.state.persist()
            self.audit.record(AuditLog.ACL_CHANGE, self.clock.now_ms(), user=admin,
                              node_id=node_id, change="add_exception",
                              principal=principal, group=group, until_ms=until_ms, allow=allow,
                              revision=self.state.meta["revision"])

    def remove_group_membership(self, admin, user, group):
        self._require_admin(admin)
        with self.lock.writing():
            self.state.remove_user_from_group(user, group)
            self.state.bump_revision()
            self.state.persist()
            self.audit.record(AuditLog.ACL_CHANGE, self.clock.now_ms(), user=admin,
                              change="membership_remove", target_user=user, group=group,
                              revision=self.state.meta["revision"])

    def close_ticket(self, admin, ticket_id):
        self._require_admin(admin)
        with self.lock.writing():
            self.state.close_ticket(ticket_id)
            self.state.bump_revision()
            self.state.persist()
            self.audit.record(AuditLog.ACL_CHANGE, self.clock.now_ms(), user=admin,
                              change="ticket_close", ticket_id=ticket_id,
                              revision=self.state.meta["revision"])

    def remove_entry(self, admin, entry_id):
        self._require_admin(admin)
        with self.lock.writing():
            entry = self.state.entries[entry_id]
            self.state.remove_entry(entry_id)
            self.state.bump_revision()
            self.state.persist()
            self.audit.record(AuditLog.ACL_CHANGE, self.clock.now_ms(), user=admin,
                              change="entry_remove", entry_id=entry_id, target=entry["target"],
                              revision=self.state.meta["revision"])

    def add_entry(self, admin, entry_id, target_id, name, groups):
        self._require_admin(admin)
        with self.lock.writing():
            self.state.add_entry(entry_id, target_id, name, groups)
            self.state.bump_revision()
            self.state.persist()
            self.audit.record(AuditLog.ACL_CHANGE, self.clock.now_ms(), user=admin,
                              change="entry_add", entry_id=entry_id, target=target_id,
                              groups=groups, revision=self.state.meta["revision"])

    # ---------- 移动 ----------
    def plan_move(self, admin, moves, keep_entries=None, new_entries=None):
        self._require_admin(admin)
        return self.moves.plan_move(admin, moves, keep_entries, new_entries)

    def commit_move(self, admin, token):
        self._require_admin(admin)
        return self.moves.commit(admin, token)

    # ---------- 查询 ----------
    def access_index(self):
        with self.lock.reading():
            return access_index(self.state, self.clock.now_ms())

    def audit_query(self, **kw):
        return self.audit.query(**kw)

    def describe_tree(self):
        out = []
        for nid, node in self.state.nodes.items():
            rec = {"id": nid, "kind": node["kind"], "name": node["name"],
                   "parent": node.get("parent"),
                   "fs_path": self.state.fs_path(nid),
                   "site": node.get("site") or self.state.site_of(nid)}
            if node["kind"] == "file":
                rec["material_id"] = node["material_id"]
                rec["size"] = self.state.file_size(nid)
            out.append(rec)
        return sorted(out, key=lambda x: x["fs_path"])

    def close(self):
        self.audit.close()
