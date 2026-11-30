"""服务的持久化状态与真实文件管理。

磁盘布局（运行目录由调用方提供，权限 0700）：
    <run>/files/                 真实文件区域，普通用户只通过服务访问
      root-east/...
    <run>/state/acl.json         目录许可（继承/阻断/例外）
    <run>/state/entries.json     兼容入口（别名，指向真实节点）
    <run>/state/materials.json   稳定资料标识与不随移动改变的可读范围
    <run>/state/users.json       团队成员
    <run>/state/tickets.json     工单（受限核对资料要求工单仍开放）
    <run>/state/meta.json        修订号、id 序列等
    <run>/audit.log.jsonl        审计日志（由 audit 模块管理）

资料身份用稳定 material_id；移动目录时文件物理 rename，但材料记录不复制、不改范围。
"""

import json
import os
import shutil

from .errors import Conflict, NotFound


class StateStore:
    def __init__(self, run_dir):
        self.run_dir = os.path.abspath(run_dir)
        self.files_root = os.path.join(self.run_dir, "files")
        self.state_dir = os.path.join(self.run_dir, "state")
        self.acl_path = os.path.join(self.state_dir, "acl.json")
        self.entries_path = os.path.join(self.state_dir, "entries.json")
        self.materials_path = os.path.join(self.state_dir, "materials.json")
        self.users_path = os.path.join(self.state_dir, "users.json")
        self.tickets_path = os.path.join(self.state_dir, "tickets.json")
        self.meta_path = os.path.join(self.state_dir, "meta.json")
        os.makedirs(self.files_root, exist_ok=True)
        os.makedirs(self.state_dir, exist_ok=True)
        os.chmod(self.run_dir, 0o700)
        # 节点：node_id -> {id, parent, name, kind: 'dir'|'file', material_id?}
        self.nodes = {}
        self.children = {}   # node_id -> [child_id, ...]（顺序即目录顺序）
        self.acl = {}        # node_id -> {groups:[...], inherit:bool, exceptions:[{principal?, group?, until_ms, allow:bool}]}
        self.entries = {}    # entry_id -> {id, target, name, groups:[...], keep_from?}
        self.materials = {}  # material_id -> {id, scope:[groups], ticket?}
        self.users = {}      # user -> {groups:[...], admin:bool}
        self.tickets = {}    # ticket_id -> {id, open:bool}
        self.meta = {"revision": 0, "seq": 0}
        self._load()

    # ---------- 持久化 ----------
    def _load(self):
        if os.path.exists(self.meta_path):
            self.nodes = self._read_json(self._node_dump_path(), default={})
            self.children = self._read_json(self._children_dump_path(), default={})
            self.acl = self._read_json(self.acl_path, default={})
            self.entries = self._read_json(self.entries_path, default={})
            self.materials = self._read_json(self.materials_path, default={})
            self.users = self._read_json(self.users_path, default={})
            self.tickets = self._read_json(self.tickets_path, default={})
            self.meta = self._read_json(self.meta_path, default={"revision": 0, "seq": 0})

    def _node_dump_path(self):
        return os.path.join(self.state_dir, "nodes.json")

    def _children_dump_path(self):
        return os.path.join(self.state_dir, "children.json")

    @staticmethod
    def _read_json(path, default):
        if not os.path.exists(path):
            return default
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    def _write_json(self, path, data):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    def persist(self):
        self._write_json(self._node_dump_path(), self.nodes)
        self._write_json(self._children_dump_path(), self.children)
        self._write_json(self.acl_path, self.acl)
        self._write_json(self.entries_path, self.entries)
        self._write_json(self.materials_path, self.materials)
        self._write_json(self.users_path, self.users)
        self._write_json(self.tickets_path, self.tickets)
        self._write_json(self.meta_path, self.meta)

    def bump_revision(self):
        self.meta["revision"] += 1
        return self.meta["revision"]

    def next_id(self, prefix):
        self.meta["seq"] += 1
        return f"{prefix}-{self.meta['seq']}"

    # ---------- 树与真实文件 ----------
    def fs_path(self, node_id):
        """节点在真实文件区域的绝对路径（沿父链拼名）。"""
        chain = []
        cur = node_id
        seen = set()
        while cur is not None:
            if cur in seen:
                raise Conflict("tree_cycle", f"父关系出现循环: {cur}")
            seen.add(cur)
            node = self.nodes.get(cur)
            if node is None:
                raise NotFound("node_missing", f"节点不存在: {cur}")
            chain.append(node["name"])
            cur = node.get("parent")
        chain.reverse()
        return os.path.join(self.files_root, *chain)

    def require_node(self, node_id):
        node = self.nodes.get(node_id)
        if node is None:
            raise NotFound("node_missing", f"节点不存在: {node_id}")
        return node

    def root_of(self, node_id):
        cur = self.require_node(node_id)
        while cur.get("parent"):
            cur = self.nodes[cur["parent"]]
        return cur["id"]

    def site_of(self, node_id):
        root = self.root_of(node_id)
        return self.nodes[root].get("site")

    def create_root(self, node_id, name, site):
        if node_id in self.nodes:
            raise Conflict("node_exists", f"节点已存在: {node_id}")
        self.nodes[node_id] = {"id": node_id, "parent": None, "name": name,
                               "kind": "dir", "site": site}
        self.children[node_id] = []
        os.makedirs(self.fs_path(node_id), exist_ok=True)
        return node_id

    def create_dir(self, node_id, parent_id, name):
        if node_id in self.nodes:
            raise Conflict("node_exists", f"节点已存在: {node_id}")
        self.require_node(parent_id)
        if name in os.listdir(self.fs_path(parent_id)):
            raise Conflict("name_taken", f"目录名已被占用: {name}")
        self.nodes[node_id] = {"id": node_id, "parent": parent_id, "name": name, "kind": "dir"}
        self.children.setdefault(parent_id, []).append(node_id)
        self.children[node_id] = []
        os.makedirs(self.fs_path(node_id), exist_ok=True)
        return node_id

    def create_file(self, node_id, parent_id, name, material_id, content_bytes):
        if node_id in self.nodes:
            raise Conflict("node_exists", f"节点已存在: {node_id}")
        self.require_node(parent_id)
        path = os.path.join(self.fs_path(parent_id), name)
        if os.path.exists(path):
            raise Conflict("name_taken", f"文件名已被占用: {name}")
        self.nodes[node_id] = {"id": node_id, "parent": parent_id, "name": name,
                               "kind": "file", "material_id": material_id}
        self.children.setdefault(parent_id, []).append(node_id)
        with open(path, "wb") as fh:
            fh.write(content_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        return node_id

    def write_file_bytes(self, node_id, content_bytes, append=False):
        node = self.require_node(node_id)
        if node["kind"] != "file":
            raise Conflict("not_a_file", f"不是资料文件: {node_id}")
        mode = "ab" if append else "wb"
        with open(self.fs_path(node_id), mode) as fh:
            fh.write(content_bytes)
            fh.flush()
            os.fsync(fh.fileno())

    def read_file_bytes(self, node_id, offset=0, length=None):
        node = self.require_node(node_id)
        if node["kind"] != "file":
            raise Conflict("not_a_file", f"不是资料文件: {node_id}")
        with open(self.fs_path(node_id), "rb") as fh:
            fh.seek(offset)
            return fh.read() if length is None else fh.read(length)

    def file_size(self, node_id):
        return os.path.getsize(self.fs_path(node_id))

    def find_child(self, parent_id, name):
        for child_id in self.children.get(parent_id, []):
            if self.nodes[child_id]["name"] == name:
                return child_id
        return None

    # ---------- 许可 ----------
    def set_acl(self, node_id, groups=None, inherit=None):
        self.require_node(node_id)
        rec = self.acl.setdefault(node_id, {"groups": [], "inherit": True, "exceptions": []})
        if groups is not None:
            rec["groups"] = list(dict.fromkeys(groups))
        if inherit is not None:
            rec["inherit"] = bool(inherit)
        # 注意：例外列表不被覆盖，例外只能通过 add_exception 显式增减。
        rec.setdefault("exceptions", [])
        return rec

    def add_exception(self, node_id, until_ms, principal=None, group=None, allow=True):
        self.require_node(node_id)
        rec = self.acl.setdefault(node_id, {"groups": [], "inherit": True, "exceptions": []})
        rec["exceptions"].append({"principal": principal, "group": group,
                                  "until_ms": int(until_ms), "allow": bool(allow)})

    # ---------- 兼容入口 ----------
    def add_entry(self, entry_id, target_id, name, groups):
        if entry_id in self.entries:
            raise Conflict("entry_exists", f"入口已存在: {entry_id}")
        self.require_node(target_id)
        # 兼容入口只能指向真实目录/文件节点；入口之间不允许互相指向，避免别名成环。
        target = self.nodes[target_id]
        if target.get("kind") not in ("dir", "file"):
            raise Conflict("entry_target_invalid", f"入口目标必须是真实节点: {target_id}")
        self.entries[entry_id] = {"id": entry_id, "target": target_id,
                                  "name": name, "groups": list(dict.fromkeys(groups))}

    def remove_entry(self, entry_id):
        if entry_id not in self.entries:
            raise NotFound("entry_missing", f"入口不存在: {entry_id}")
        del self.entries[entry_id]

    # ---------- 资料 ----------
    def register_material(self, material_id, scope_groups, ticket_id=None):
        if material_id in self.materials:
            raise Conflict("material_exists", f"资料已登记: {material_id}")
        self.materials[material_id] = {"id": material_id,
                                       "scope": list(dict.fromkeys(scope_groups)),
                                       "ticket": ticket_id}

    def material_of(self, node_id):
        node = self.require_node(node_id)
        if node["kind"] != "file":
            raise Conflict("not_a_file", f"不是资料文件: {node_id}")
        return self.materials[node["material_id"]]

    # ---------- 用户与工单 ----------
    def upsert_user(self, user, groups, admin=False):
        self.users[user] = {"groups": list(dict.fromkeys(groups)), "admin": bool(admin)}

    def remove_user_from_group(self, user, group):
        rec = self.users.get(user)
        if rec is None:
            raise NotFound("user_missing", f"用户不存在: {user}")
        rec["groups"] = [g for g in rec["groups"] if g != group]

    def close_ticket(self, ticket_id):
        if ticket_id not in self.tickets:
            raise NotFound("ticket_missing", f"工单不存在: {ticket_id}")
        self.tickets[ticket_id]["open"] = False

    def open_ticket(self, ticket_id):
        self.tickets[ticket_id] = {"id": ticket_id, "open": True}

    # ---------- 物理移动（在写锁与事务日志保护下由 moves 模块调用） ----------
    def reparent(self, node_id, new_parent_id):
        node = self.require_node(node_id)
        old_parent = node.get("parent")
        old_abs = self.fs_path(node_id)
        node["parent"] = new_parent_id
        new_abs = self.fs_path(node_id)
        os.makedirs(os.path.dirname(new_abs), exist_ok=True)
        os.rename(old_abs, new_abs)
        if old_parent is not None:
            self.children[old_parent] = [c for c in self.children.get(old_parent, []) if c != node_id]
        self.children.setdefault(new_parent_id, []).append(node_id)
        return {"node": node_id, "old_path": old_abs, "new_path": new_abs,
                "old_parent": old_parent, "new_parent": new_parent_id}

    def undo_reparent(self, journal_record):
        node = self.nodes[journal_record["node"]]
        node["parent"] = journal_record["old_parent"]
        os.rename(journal_record["new_path"], journal_record["old_path"])
        self.children[journal_record["new_parent"]] = [
            c for c in self.children[journal_record["new_parent"]] if c != node["id"]]
        if journal_record["old_parent"] is not None:
            self.children.setdefault(journal_record["old_parent"], []).append(node["id"])

    def snapshot(self):
        """深拷贝可变结构，供预览在隔离副本上推演移动。"""
        return {
            "nodes": json.loads(json.dumps(self.nodes)),
            "children": json.loads(json.dumps(self.children)),
            "acl": json.loads(json.dumps(self.acl)),
            "entries": json.loads(json.dumps(self.entries)),
            "materials": json.loads(json.dumps(self.materials)),
            "tickets": json.loads(json.dumps(self.tickets)),
        }

    def destroy(self):
        shutil.rmtree(self.run_dir, ignore_errors=True)
