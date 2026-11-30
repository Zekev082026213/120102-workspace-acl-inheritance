"""本地 HTTP 服务：所有访问只经本服务，普通用户不直接访问文件区域。

身份用请求头 ``X-User`` 表示（本地演练的简化身份），管理员动作由服务内 admin 标志裁决。
请求与响应均为 JSON；读会话交付 base64 字节。
"""

import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .core import FileService
from .errors import ServiceError


class _Handler(BaseHTTPRequestHandler):
    server_version = "LocalAclFileService/1.0"

    def log_message(self, fmt, *args):  # 安静运行，审计走 audit log
        return

    @property
    def svc(self) -> FileService:
        return self.server.svc

    def _user(self):
        user = self.headers.get("X-User")
        if not user:
            raise ServiceError("auth_required", "缺少 X-User 请求头", http=401)
        return user

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ServiceError("bad_json", f"请求体不是合法 JSON: {exc}")

    def _send(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, fn):
        try:
            result = fn()
            self._send(200, result if result is not None else {"ok": True})
        except ServiceError as exc:
            self._send(exc.http, exc.to_dict())
        except Exception as exc:  # 防御：异常不外泄堆栈，落审计由调用层处理
            self._send(500, {"error": "internal", "message": str(exc)})

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        def one(name):
            return qs.get(name, [None])[0]

        if parsed.path == "/health":
            return self._handle(lambda: {"ok": True, "now_ms": self.svc.clock.now_ms()})
        if parsed.path == "/tree":
            return self._handle(lambda: {"nodes": self.svc.describe_tree()})
        if parsed.path == "/access":
            return self._handle(lambda: {"index": self.svc.access_index()})
        if parsed.path == "/file":
            user, path = self._user(), one("path")
            return self._handle(self._get_file(user, path))
        if parsed.path == "/audit":
            return self._handle(lambda: {"events": self.svc.audit_query(
                material_id=one("material_id"), site=one("site"),
                event_type=one("type"), user=one("user"))})
        if parsed.path == "/session":
            token = one("token")
            return self._handle(lambda: {"session": self.svc.sessions.get(token)})
        self._send(404, {"error": "not_found", "message": parsed.path})

    def _get_file(self, user, path):
        def run():
            try:
                data, ctx = self.svc.read_file(user, path)
                return {"path": path, "material_id": ctx["material_id"],
                        "site": ctx["site"], "entry_id": ctx["entry_id"],
                        "size": len(data),
                        "content_base64": base64.b64encode(data).decode("ascii")}
            except ServiceError as exc:
                if exc.http == 403:
                    self.svc.deny_read(user, path, exc.code, exc.message)
                raise
        return run

    def do_POST(self):
        parsed = urlparse(self.path)
        routes = {
            "/sessions/open": self._open_session,
            "/sessions/read": self._read_session,
            "/sessions/close": self._close_session,
            "/moves/plan": self._plan_move,
            "/moves/commit": self._commit_move,
            "/admin/acl": self._set_acl,
            "/admin/exception": self._add_exception,
            "/admin/membership/remove": self._remove_membership,
            "/admin/ticket/close": self._close_ticket,
            "/admin/entry/remove": self._remove_entry,
            "/admin/entry/add": self._add_entry,
            "/admin/clock/advance": self._advance_clock,
        }
        fn = routes.get(parsed.path)
        if fn is None:
            return self._send(404, {"error": "not_found", "message": parsed.path})
        self._handle(fn)

    def _open_session(self):
        body, user = self._body(), self._user()
        if body.get("mode", "read") == "write":
            return {"session": _json_session(self.svc.open_write_session(user, body["path"]))}
        return {"session": _json_session(
            self.svc.open_read_session(user, body["path"], pin=bool(body.get("pin"))))}

    def _read_session(self):
        body = self._body()
        data, sess = self.svc.read_session(body["token"], int(body.get("length", 4096)))
        return {"session": _json_session(sess),
                "data_base64": base64.b64encode(data).decode("ascii"),
                "delivered": len(data)}

    def _close_session(self):
        body = self._body()
        return {"session": _json_session(self.svc.close_session(body["token"]))}

    def _plan_move(self):
        body, admin = self._body(), self._user()
        report, token = self.svc.plan_move(admin, body["moves"],
                                           body.get("keep_entries"), body.get("new_entries"))
        return {"report": report, "token": token}

    def _commit_move(self):
        body, admin = self._body(), self._user()
        return self.svc.commit_move(admin, body["token"])

    def _set_acl(self):
        body, admin = self._body(), self._user()
        return {"acl": self.svc.set_directory_acl(admin, body["node_id"],
                                                  groups=body.get("groups"),
                                                  inherit=body.get("inherit"))}

    def _add_exception(self):
        body, admin = self._body(), self._user()
        self.svc.add_exception(admin, body["node_id"], int(body["until_ms"]),
                               principal=body.get("principal"), group=body.get("group"),
                               allow=bool(body.get("allow", True)))
        return {"ok": True}

    def _remove_membership(self):
        body, admin = self._body(), self._user()
        self.svc.remove_group_membership(admin, body["user"], body["group"])
        return {"ok": True}

    def _close_ticket(self):
        body, admin = self._body(), self._user()
        self.svc.close_ticket(admin, body["ticket_id"])
        return {"ok": True}

    def _remove_entry(self):
        body, admin = self._body(), self._user()
        self.svc.remove_entry(admin, body["entry_id"])
        return {"ok": True}

    def _add_entry(self):
        body, admin = self._body(), self._user()
        self.svc.add_entry(admin, body["entry_id"], body["target"],
                           body["name"], body["groups"])
        return {"ok": True}

    def _advance_clock(self):
        body = self._body()
        ms = self.svc.clock.advance(seconds=int(body.get("seconds", 0)),
                                    minutes=int(body.get("minutes", 0)))
        return {"now_ms": ms}


def _json_session(sess):
    out = dict(sess)
    return out


def serve(run_dir, host="127.0.0.1", port=0, clock=None):
    service = FileService(run_dir, clock=clock)
    httpd = ThreadingHTTPServer((host, port), _Handler)
    httpd.svc = service
    return httpd, service
