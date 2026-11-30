"""读写会话：长读请求的明确允许范围与许可缩减后的服务端拦截。

读会话在建立时：
- 通过完整授权（入口 × 资料范围 × 工单）；
- 记录"明确允许持续读取的范围"（pin_allow_to_close=True 时，会话期内钉住当前授权，
  对应题述已有长读请求必须保住的明确允许范围）；
- 每次读片段都做服务端复核：未交付字节若已不在当前允许范围内则拦截，
  但钉住范围内的未交付字节继续交付；经独立许可的其它路径打开的新会话不受影响。
- 会话关闭（或被拦截终止）时记录实际结束位置（字节偏移与原因）。

写会话需要资料 scope 内团队且入口链路有效，支持追加写；移动同样保持稳定资料标识。
"""

import threading
import uuid

from .audit import AuditLog
from .authz import check_node_access, check_read, user_groups
from .errors import Conflict, Denied, NotFound


class SessionStore:
    def __init__(self, state, clock, audit: AuditLog):
        self.state = state
        self.clock = clock
        self.audit = audit
        self._sessions = {}
        self._lock = threading.Lock()

    def _new_token(self):
        return "sess-" + uuid.uuid4().hex

    # ---------- 读会话 ----------
    def open_read(self, user, path, pin_allow_to_close=False):
        now = self.clock.now_ms()
        ctx = check_read(self.state, user, path, now)
        size = self.state.file_size(ctx["node_id"])
        token = self._new_token()
        # 快照本次授权依据：命中的有效团队、命中的未到期个人例外、资料范围与工单状态。
        pinned_exceptions = self._collect_pinned_exceptions(ctx, user)
        sess = {
            "token": token,
            "kind": "read",
            "user": user,
            "node_id": ctx["node_id"],
            "material_id": ctx["material_id"],
            "opened_entry_id": ctx["entry_id"],
            "opened_path": path,
            "site": ctx["site"],
            "opened_at": now,
            "offset": 0,
            "size": size,
            "pinned": bool(pin_allow_to_close),
            "pinned_groups": sorted(set(user_groups(self.state, user))
                                    & set(ctx["effective_groups"])),
            "pinned_principal_exceptions": pinned_exceptions,
            "pinned_scope": list(self.state.materials[ctx["material_id"]]["scope"]),
            "pinned_ticket": self.state.materials[ctx["material_id"]].get("ticket"),
            "pinned_ticket_open": self._ticket_open(ctx["material_id"]),
            "status": "open",
            "end_reason": None,
            "ended_at": None,
        }
        with self._lock:
            self._sessions[token] = sess
        self.audit.record(AuditLog.SESSION_OPEN, now, user=user,
                          material_id=ctx["material_id"], site=ctx["site"],
                          path=path, entry_id=ctx["entry_id"],
                          pinned=pin_allow_to_close, pinned_groups=sess["pinned_groups"],
                          size=size, session=token)
        return sess

    def _collect_pinned_exceptions(self, ctx, user):
        """收集授权链路上命中的、未到期的个人允许例外（移动后这些节点 id 不变）。"""
        hits = []
        now = self.clock.now_ms()
        for node_id in ctx["chain"]:
            acl_rec = self.state.acl.get(node_id, {})
            for ex in acl_rec.get("exceptions", []):
                if (ex.get("principal") == user and ex.get("allow", True)
                        and now < ex["until_ms"]):
                    hits.append({"node_id": node_id, "until_ms": ex["until_ms"]})
        return hits

    def _ticket_open(self, material_id):
        ticket_id = self.state.materials[material_id].get("ticket")
        if not ticket_id:
            return None
        ticket = self.state.tickets.get(ticket_id)
        return bool(ticket and ticket["open"])

    def _pinned_still_allows(self, sess):
        """钉住范围是否仍覆盖该会话：团队、个人例外、资料范围、工单按建立时快照核对。"""
        current_groups = set(user_groups(self.state, sess["user"]))
        group_ok = bool(current_groups & set(sess.get("pinned_groups", [])))
        exception_ok = False
        now = self.clock.now_ms()
        for pinned in sess.get("pinned_principal_exceptions", []):
            acl_rec = self.state.acl.get(pinned["node_id"], {})
            for ex in acl_rec.get("exceptions", []):
                if (ex.get("principal") == sess["user"] and ex.get("allow", True)
                        and ex["until_ms"] == pinned["until_ms"] and now < ex["until_ms"]):
                    exception_ok = True
        if not (group_ok or exception_ok):
            return False, "pinned_entry_basis_lost"
        # 资料范围：团队命中或个人例外依据仍在。
        material = self.state.materials[sess["material_id"]]
        if not exception_ok and not (current_groups & set(material["scope"])):
            return False, "pinned_scope_lost"
        if sess["pinned_ticket"]:
            ticket = self.state.tickets.get(sess["pinned_ticket"])
            if not (ticket and ticket["open"]):
                return False, "pinned_ticket_closed"
        return True, None

    def read(self, token, length):
        now = self.clock.now_ms()
        with self._lock:
            sess = self._sessions.get(token)
            if sess is None:
                raise NotFound("session_missing", "会话不存在")
            if sess["kind"] != "read":
                raise Conflict("not_read_session", "该会话不是读会话")
            if sess["status"] != "open":
                raise Conflict("session_closed",
                               f"会话已结束: {sess['end_reason']}",
                               end_offset=sess["offset"], end_reason=sess["end_reason"])

            if sess["offset"] >= sess["size"]:
                self._close_locked(sess, "eof", now)
                return b"", sess

            # 活授权复核：入口/目录许可可能已被移动或许可缩减改变。
            allowed, payload, live_path = check_node_access(
                self.state, sess["user"], sess["node_id"], now)
            if not allowed:
                if sess["pinned"]:
                    still, _ = self._pinned_still_allows(sess)
                    if still:
                        # 明确允许持续读取的钉住范围：未交付部分继续交付。
                        live_path = f"pinned:{sess['opened_path']}"
                        allowed = True
                if not allowed:
                    # 服务端拦住未交付部分，会话在当前偏移处收口。
                    reason = payload if isinstance(payload, str) else "denied"
                    self._close_locked(sess, f"blocked:{reason}", now)
                    self.audit.record(AuditLog.SESSION_BLOCKED, now, user=sess["user"],
                                      material_id=sess["material_id"], site=sess["site"],
                                      session=token, path=sess["opened_path"],
                                      end_offset=sess["offset"], size=sess["size"],
                                      reason=reason)
                    raise Denied("session_blocked",
                                 f"许可缩减，未交付部分在服务端拦截，会话结束于字节 {sess['offset']}",
                                 end_offset=sess["offset"], reason=reason)

            want = min(int(length), sess["size"] - sess["offset"])
            data = self.state.read_file_bytes(sess["node_id"], sess["offset"], want)
            sess["offset"] += len(data)
            self.audit.record(AuditLog.SESSION_READ, now, user=sess["user"],
                              material_id=sess["material_id"], site=sess["site"],
                              session=token, path=live_path,
                              offset=sess["offset"] - len(data),
                              delivered=len(data), new_offset=sess["offset"],
                              pinned=sess["pinned"])
            if sess["offset"] >= sess["size"]:
                self._close_locked(sess, "eof", now)
            return data, sess

    def _close_locked(self, sess, reason, now):
        sess["status"] = "closed"
        sess["end_reason"] = reason
        sess["ended_at"] = now
        self.audit.record(AuditLog.SESSION_CLOSED, now, user=sess["user"],
                          material_id=sess["material_id"], site=sess["site"],
                          session=sess["token"], path=sess["opened_path"],
                          end_offset=sess.get("offset", sess.get("bytes_written", 0)),
                          size=sess.get("size"), reason=reason)

    def close(self, token):
        with self._lock:
            sess = self._sessions.get(token)
            if sess is None:
                raise NotFound("session_missing", "会话不存在")
            if sess["status"] == "open":
                self._close_locked(sess, "client_close", self.clock.now_ms())
            return dict(sess)

    def get(self, token):
        with self._lock:
            sess = self._sessions.get(token)
            if sess is None:
                raise NotFound("session_missing", "会话不存在")
            return dict(sess)

    # ---------- 写会话 ----------
    def open_write(self, user, path):
        now = self.clock.now_ms()
        ctx = check_read(self.state, user, path, now)  # 写同样要过入口与资料范围
        node = self.state.require_node(ctx["node_id"])
        if node["kind"] != "file":
            raise Conflict("not_a_file", "目标不是资料文件")
        token = self._new_token()
        sess = {"token": token, "kind": "write", "user": user,
                "node_id": ctx["node_id"], "material_id": ctx["material_id"],
                "opened_path": path, "site": ctx["site"], "opened_at": now,
                "status": "open", "end_reason": None, "ended_at": None,
                "bytes_written": 0}
        with self._lock:
            self._sessions[token] = sess
        self.audit.record(AuditLog.SESSION_OPEN, now, user=user,
                          material_id=ctx["material_id"], site=ctx["site"],
                          path=path, entry_id=ctx["entry_id"], pinned=False,
                          session=token, mode="write")
        return sess

    def write(self, token, data: bytes, append=True):
        now = self.clock.now_ms()
        with self._lock:
            sess = self._sessions.get(token)
            if sess is None:
                raise NotFound("session_missing", "会话不存在")
            if sess["kind"] != "write" or sess["status"] != "open":
                raise Conflict("session_not_open", "写会话不可用")
            # 写入前再次复核：许可可能在会话期间缩减。
            allowed, payload, _ = check_node_access(
                self.state, sess["user"], sess["node_id"], now)
            if not allowed:
                self._close_locked(sess, f"blocked:{payload}", now)
                raise Denied("write_blocked", "写入被服务端拦截", reason=payload)
            self.state.write_file_bytes(sess["node_id"], data, append=append)
            sess["bytes_written"] += len(data)
            self.audit.record(AuditLog.FS_WRITE, now, user=sess["user"],
                              material_id=sess["material_id"], site=sess["site"],
                              session=token, bytes_written=len(data),
                              total=sess["bytes_written"])
            return sess["bytes_written"]
