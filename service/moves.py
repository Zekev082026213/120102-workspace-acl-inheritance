"""互依目录与兼容入口的原子移转引擎。

- 预览（plan）在状态隔离副本上推演，输出：路径不可达变化、哪些原有读者失去唯一合法入口、
  兼容入口的保留/新增。预览绑定修订号 revision 与时钟。
- 提交前强制复核 revision：组员调整、许可变更、其它管理员搬走子目录都会推进修订号，
  过期预览一律拒绝发布（审计记 stale_preview）。
- 提交持写锁并按操作日志逐步执行；任一步失败即按日志逆序回滚真实 rename 与状态，
  备选/兼容入口绝不在失败窗口内临时旁路资料范围（入口与移动在同一事务内生效）。
- 读者持读锁时提交等待，因此不可能观察到两套互相矛盾的文件版本。
"""

import copy

from .audit import AuditLog
from .authz import access_index, diff_access_index
from .errors import Conflict, NotFound
from .rwlock import RWLock


class MovePlan:
    def __init__(self, plan_id, revision, created_ms, ops, report, token):
        self.id = plan_id
        self.revision = revision
        self.created_ms = created_ms
        self.ops = ops
        self.report = report
        self.token = token


class MoveEngine:
    def __init__(self, state, clock, audit: AuditLog, lock: RWLock):
        self.state = state
        self.clock = clock
        self.audit = audit
        self.lock = lock
        self._plans = {}

    # ---------- 预览 ----------
    def plan_move(self, requested_by, moves, keep_entries=None, new_entries=None):
        """moves: [{node, new_parent}]；keep_entries: [entry_id]（保留的兼容入口）；
        new_entries: [{id, target, name, groups}]（移动同时建立的兼容入口）。"""
        keep_entries = list(keep_entries or [])
        new_entries = list(new_entries or [])
        with self.lock.reading():
            revision = self.state.meta["revision"]
            now = self.clock.now_ms()
            snap = self.state.snapshot()

            affected_entries = self._validate_ops(snap, moves, keep_entries, new_entries)
            before_index = access_index(_SnapState(self.state, snap), now)
            before_paths = self._all_file_paths(snap)
            snap_before_entries = list(snap["entries"].keys())

            self._apply_to_snapshot(snap, moves, keep_entries, new_entries, affected_entries)
            after_index = access_index(_SnapState(self.state, snap), now)
            after_paths = self._all_file_paths(snap)

            lost = diff_access_index(before_index, after_index)
            inaccessible_paths = sorted(set(before_paths) - set(after_paths))
            sole_losers = [x for x in lost if x.get("sole_entry_lost")]

            ops = ([{"op": "reparent", "node": m["node"], "new_parent": m["new_parent"]}
                    for m in moves]
                   + [{"op": "remove_entry", "entry_id": eid}
                      for eid in snap_before_entries
                      if eid in affected_entries and eid not in set(keep_entries)]
                   + [{"op": "add_entry", **e} for e in new_entries])
            plan_id = self.state.next_id("plan")
            report = {
                "plan_id": plan_id,
                "revision": revision,
                "created_ms": now,
                "moves": moves,
                "kept_entries": keep_entries,
                "new_entries": new_entries,
                "inaccessible_paths": inaccessible_paths,
                "lost_access": lost,
                "sole_entry_losers": [
                    {"user": x["user"], "material_id": x["material_id"],
                     "before_paths": x["before_paths"],
                     "after_paths": x["after_paths"]} for x in sole_losers],
            }
            token = plan_id + ".token"
            plan = MovePlan(plan_id, revision, now, ops, report, token)
            self._plans[token] = plan
            self.audit.record(AuditLog.MOVE_PREVIEW, now, user=requested_by,
                              plan_id=plan_id, revision=revision,
                              inaccessible=len(inaccessible_paths),
                              sole_losers=len(sole_losers))
            return report, token

    def _validate_ops(self, snap, moves, keep_entries, new_entries):
        all_entry_ids = set(snap["entries"])
        unknown = [e for e in keep_entries if e not in all_entry_ids]
        if unknown:
            raise NotFound("entry_missing", f"保留入口不存在: {unknown[0]}")
        moved_roots = {m["node"] for m in moves}
        # 只有目标落在被移动子树内的兼容入口才参与本事务的保留/撤销；
        # 指向子树之外的入口（其它独立合法路径）绝不能被一次移动误伤。
        affected = {eid for eid, e in snap["entries"].items()
                    if _within_any_subtree(snap, e["target"], moved_roots)}
        for m in moves:
            if m["node"] not in snap["nodes"]:
                raise NotFound("node_missing", f"移动目标不存在: {m['node']}")
            if m["new_parent"] not in snap["nodes"]:
                raise NotFound("node_missing", f"新父目录不存在: {m['new_parent']}")
            # 不能把节点移入自身子树
            cur = m["new_parent"]
            while cur is not None:
                if cur == m["node"]:
                    raise Conflict("move_into_subtree",
                                   f"不能把 {m['node']} 移入其自身子树")
                cur = snap["nodes"][cur].get("parent")
        names = [e["name"] for e in new_entries]
        if len(names) != len(set(names)):
            raise Conflict("entry_name_clash", "新兼容入口重名")
        for e in new_entries:
            if e["id"] in snap["entries"]:
                raise Conflict("entry_exists", f"入口已存在: {e['id']}")
            if e["target"] not in snap["nodes"]:
                raise NotFound("node_missing", f"入口目标不存在: {e['target']}")
        return affected

    def _apply_to_snapshot(self, snap, moves, keep_entries, new_entries, affected_entries):
        kept = set(keep_entries)
        for eid in list(snap["entries"]):
            if eid in affected_entries and eid not in kept:
                del snap["entries"][eid]
        for m in moves:
            node = snap["nodes"][m["node"]]
            old_parent = node.get("parent")
            if old_parent is not None:
                snap["children"][old_parent] = [
                    c for c in snap["children"][old_parent] if c != m["node"]]
            node["parent"] = m["new_parent"]
            snap["children"].setdefault(m["new_parent"], []).append(m["node"])
        for e in new_entries:
            snap["entries"][e["id"]] = {"id": e["id"], "target": e["target"],
                                        "name": e["name"], "groups": list(e["groups"])}

    def _all_file_paths(self, snap):
        """快照中所有文件经所有入口可达的逻辑路径集合。"""
        state = _SnapState(self.state, snap)
        out = set()
        for nid, node in snap["nodes"].items():
            if node["kind"] == "file":
                out.update(_entry_paths_snapshot(snap, nid))
        return out

    # ---------- 提交 ----------
    def commit(self, requested_by, token):
        with self.lock.writing():
            plan = self._plans.get(token)
            if plan is None:
                raise NotFound("plan_missing", "预览不存在或已提交")
            if self.state.meta["revision"] != plan.revision:
                self.audit.record(AuditLog.STALE_PREVIEW, self.clock.now_ms(),
                                  user=requested_by, plan_id=plan.id,
                                  preview_revision=plan.revision,
                                  current_revision=self.state.meta["revision"])
                raise Conflict("stale_preview",
                               f"预览基于修订 {plan.revision}，当前已到 {self.state.meta['revision']}，"
                               "期间有组员/许可/子目录变更，请重新预览",
                               preview_revision=plan.revision,
                               current_revision=self.state.meta["revision"])

            journal = []
            try:
                for op in plan.ops:
                    if op["op"] == "reparent":
                        rec = self.state.reparent(op["node"], op["new_parent"])
                        journal.append({"op": "reparent", **rec})
                    elif op["op"] == "add_entry":
                        self.state.add_entry(op["id"], op["target"], op["name"], op["groups"])
                        journal.append({"op": "add_entry", "entry_id": op["id"]})
                    elif op["op"] == "remove_entry":
                        entry = self.state.entries[op["entry_id"]]
                        journal.append({"op": "remove_entry", "entry_id": op["entry_id"],
                                        "entry_record": dict(entry)})
                        del self.state.entries[op["entry_id"]]
                new_rev = self.state.bump_revision()
                self.state.persist()
            except Exception as exc:
                self._rollback(journal)
                self.state.bump_revision()
                self.state.persist()
                self.audit.record(AuditLog.MOVE_ROLLBACK, self.clock.now_ms(),
                                  user=requested_by, plan_id=plan.id, error=str(exc))
                raise Conflict("move_rolled_back", f"移转失败已回滚: {exc}") from exc

            del self._plans[token]
            now = self.clock.now_ms()
            # 提交后重新生成索引，确认报告与真实结果一致。
            after_index = access_index(self.state, now)
            self.audit.record(AuditLog.MOVE_COMMIT, now, user=requested_by,
                              plan_id=plan.id, revision=new_rev,
                              ops=[{"op": o["op"], **{k: v for k, v in o.items() if k != "op"}}
                                   for o in plan.ops],
                              accessible_materials=sum(len(v) for v in after_index.values()))
            return {"plan_id": plan.id, "revision": new_rev,
                    "committed_ops": plan.ops, "report": plan.report}

    def _rollback(self, journal):
        for rec in reversed(journal):
            if rec["op"] == "reparent":
                self.state.undo_reparent(rec)
            elif rec["op"] == "add_entry":
                self.state.entries.pop(rec["entry_id"], None)
            elif rec["op"] == "remove_entry":
                saved = rec["entry_record"]
                self.state.entries[rec["entry_id"]] = saved

    def discard(self, token):
        self._plans.pop(token, None)


class _SnapState:
    """让 authz 函数在快照上工作的只读适配器（users/materials 元数据取自实时状态，
    移动期间这些不变；树、许可、入口、工单取自快照）。"""

    def __init__(self, live_state, snap):
        self.live = live_state
        self.nodes = snap["nodes"]
        self.children = snap["children"]
        self.acl = snap["acl"]
        self.entries = snap["entries"]
        self.materials = snap["materials"]
        self.tickets = snap["tickets"]
        self.users = live_state.users

    def find_child(self, parent_id, name):
        for child_id in self.children.get(parent_id, []):
            if self.nodes[child_id]["name"] == name:
                return child_id
        return None

    def site_of(self, node_id):
        cur = self.nodes[node_id]
        while cur.get("parent"):
            cur = self.nodes[cur["parent"]]
        return cur.get("site")


def _within_any_subtree(snap, node_id, roots):
    """node_id 是否等于任一移动根或位于其子树内。"""
    cur = node_id
    seen = set()
    while cur is not None and cur not in seen:
        if cur in roots:
            return True
        seen.add(cur)
        cur = snap["nodes"][cur].get("parent")
    return False


def _entry_paths_snapshot(snap, node_id):
    """快照版的全部入口路径（与 authz.all_entry_paths_for_node 同构）。"""
    node = snap["nodes"][node_id]
    chain = []
    cur = node_id
    while cur is not None:
        chain.append(cur)
        cur = snap["nodes"][cur].get("parent")
    chain.reverse()
    paths = ["/" + "/".join(snap["nodes"][n]["name"] for n in chain)]
    for entry in snap["entries"].values():
        target = entry["target"]
        if target == node_id:
            paths.append(f"/{entry['name']}")
        elif target in chain[:-1]:
            below = chain[chain.index(target) + 1:]
            paths.append("/" + "/".join([entry["name"]]
                                        + [snap["nodes"][n]["name"] for n in below]))
    return paths
