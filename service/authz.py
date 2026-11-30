"""授权判定：真实资料可读范围与入口许可的共同约束（交集）。

两条独立约束必须同时满足，缺一即拒：
1. 入口约束：用户所在团队（或未到期个人例外）能通过该入口所在的目录链。
   - 祖先许可按路径继承；显式阻断继承（inherit=false）后的祖先许可不传递。
   - 例外有到期时间，到期分钟不计入有效时段（now < until 才有效）；allow=false 的例外为显式阻断。
   - 兼容入口套用入口自身的团队许可，再继续核对目标节点以下的目录许可；别名不允许成环。
2. 资料约束：资料上登记的可读范围（scope）不随目录移动改变，必须包含用户所在团队；
   受限核对资料还要求关联工单仍开放。

因此：目录换路径不会让受限资料变成公开表；撤销某个兼容入口也不影响其它独立合法路径。
"""

from .errors import Denied, NotFound

# 拒绝原因码，直接进入审计日志
R_PATH_NOT_FOUND = "path_not_found"
R_ALIAS_LOOP = "alias_loop"
R_ENTRY_GROUP = "entry_denied_group"
R_ENTRY_EXPIRED = "entry_exception_expired"
R_ENTRY_BLOCKED = "entry_denied_exception"
R_MATERIAL_SCOPE = "material_scope_denied"
R_TICKET_CLOSED = "ticket_closed"


def user_groups(state, user):
    rec = state.users.get(user)
    return list(rec["groups"]) if rec else []


def _node_chain(state, node_id):
    """从根到节点的节点链。"""
    chain = []
    cur = node_id
    while cur is not None:
        chain.append(cur)
        cur = state.nodes[cur].get("parent")
    chain.reverse()
    return chain


def resolve_path(state, path):
    """把逻辑路径解析为 (文件节点id, 入口id或None, 经过的目录节点链)。

    路径形如 ``/root-east/handoff/schedule`` 或兼容入口 ``/Current/schedule``。
    根节点按 name 匹配；入口按 name 匹配，入口目标可为目录或文件。
    """
    parts = [p for p in path.strip("/").split("/") if p]
    if not parts:
        raise NotFound(R_PATH_NOT_FOUND, f"空路径: {path}")

    first, rest = parts[0], parts[1:]
    entry = next((e for e in state.entries.values() if e["name"] == first), None)
    seen_entries = set()
    if entry is not None:
        # 兼容入口：先落到目标节点，再沿剩余路径下行，途中若再遇别名需防环。
        if entry["id"] in seen_entries:
            raise Denied(R_ALIAS_LOOP, f"兼容入口指向成环: {entry['id']}")
        seen_entries.add(entry["id"])
        cur = state.nodes.get(entry["target"])
        if cur is None:
            raise NotFound(R_PATH_NOT_FOUND, f"入口目标缺失: {entry['id']}")
        entry_id = entry["id"]
        entry_groups = list(entry["groups"])
        chain_so_far = []  # 目标节点以下的目录链在授权时另算
        for part in rest:
            nxt = state.find_child(cur["id"], part)
            if nxt is None:
                raise NotFound(R_PATH_NOT_FOUND, f"入口下无此路径: {path}")
            cur = state.nodes[nxt]
            chain_so_far.append(nxt)
        return cur["id"], entry_id, entry_groups, chain_so_far

    # 真实根目录路径
    root = next((n for n in state.nodes.values()
                 if n.get("parent") is None and n["name"] == first), None)
    if root is None:
        raise NotFound(R_PATH_NOT_FOUND, f"根或入口不存在: {first}")
    cur = root
    chain = [root["id"]]
    for part in rest:
        nxt = state.find_child(cur["id"], part)
        if nxt is None:
            raise NotFound(R_PATH_NOT_FOUND, f"路径不存在: {path}")
        cur = state.nodes[nxt]
        chain.append(nxt)
    return cur["id"], None, None, chain


def _active_exceptions(acl_rec, now_ms):
    return [ex for ex in acl_rec.get("exceptions", []) if now_ms < ex["until_ms"]]


def effective_directory_groups(state, chain, now_ms, user, groups, entry_groups=None):
    """计算用户沿目录链实际获得的有效团队集合与个人例外标记。

    chain 为从根到目标的节点链。entry_groups 给定时（兼容入口），
    链首（入口目标节点）以入口许可为起点，目标以下节点的本地许可/阻断/例外继续生效。
    个人允许例外（principal + allow）独立于团队集合直接授予该用户通行；
    个人阻断例外（allow=false）一票否决。
    """
    effective = set()
    start_index = 0
    if entry_groups is not None:
        effective = set(entry_groups)
        start_index = 1  # chain[0] 是入口目标节点，其祖先链由入口许可替代

    had_exception = False
    principal_allow = False
    expired_exception = False
    for idx, node_id in enumerate(chain):
        acl_rec = state.acl.get(node_id, {"groups": [], "inherit": True, "exceptions": []})
        if idx >= start_index:
            if not acl_rec.get("inherit", True):
                # 阻断继承：丢弃此前所有祖先/入口传递下来的团队，只看本节点。
                effective = set(acl_rec.get("groups", []))
            else:
                effective.update(acl_rec.get("groups", []))
        # 例外（阻断继承的节点上，例外仍然生效——例外是针对该节点的显式裁决）
        for ex in _active_exceptions(acl_rec, now_ms):
            if ex.get("principal") and ex["principal"] != user:
                continue
            if ex.get("group") and ex["group"] not in groups:
                continue
            had_exception = True
            if ex["allow"]:
                if ex.get("principal"):
                    principal_allow = True  # 个人允许：直接授予该用户，不依赖团队集合
                elif ex.get("group"):
                    effective.add(ex["group"])
            else:
                raise Denied(R_ENTRY_BLOCKED, f"节点 {node_id} 上的显式阻断例外生效")
        # 记录"曾有但现已到期"的例外，便于给出更准确的拒绝原因
        for ex in acl_rec.get("exceptions", []):
            if now_ms >= ex["until_ms"]:
                if ex.get("principal") == user or (ex.get("group") and ex["group"] in groups):
                    expired_exception = True

    if principal_allow:
        return effective, True
    if not (set(groups) & effective):
        if expired_exception:
            raise Denied(R_ENTRY_EXPIRED, "入口例外已到期且无其它团队许可")
        raise Denied(R_ENTRY_GROUP,
                     f"用户 {user} 的团队 {sorted(groups)} 不在入口有效许可 {sorted(effective)} 内",
                     effective_groups=sorted(effective))
    return effective, had_exception


def check_read(state, user, path, now_ms):
    """完整读授权；通过返回授权上下文，否则抛 Denied/NotFound。"""
    node_id, entry_id, entry_groups, chain = resolve_path(state, path)
    node = state.nodes[node_id]
    if node["kind"] != "file":
        raise NotFound(R_PATH_NOT_FOUND, f"目标不是资料文件: {path}")

    groups = user_groups(state, user)
    effective, had_exception = effective_directory_groups(
        state, chain, now_ms, user, groups, entry_groups)
    if not had_exception and not (set(groups) & effective):
        raise Denied(R_ENTRY_GROUP,
                     f"用户 {user} 的团队 {sorted(groups)} 不在入口有效许可 {sorted(effective)} 内",
                     path=path, effective_groups=sorted(effective))

    material = state.materials[node["material_id"]]
    # 资料范围：团队命中，或入口链上的个人允许例外已显式授予该用户。
    if not had_exception and not (set(groups) & set(material["scope"])):
        raise Denied(R_MATERIAL_SCOPE,
                     f"资料 {material['id']} 的可读范围 {material['scope']} 不含用户团队",
                     material_id=material["id"])
    if material.get("ticket"):
        ticket = state.tickets.get(material["ticket"])
        if ticket is None or not ticket["open"]:
            raise Denied(R_TICKET_CLOSED,
                         f"受限资料 {material['id']} 关联工单 {material.get('ticket')} 已关闭或不存在",
                         material_id=material["id"])
    return {
        "node_id": node_id,
        "material_id": material["id"],
        "entry_id": entry_id,
        "path": path,
        "chain": chain,
        "entry_groups": entry_groups,
        "effective_groups": sorted(effective),
        "principal_exception": had_exception,
        "site": state.site_of(node_id),
    }


def check_node_access(state, user, node_id, now_ms):
    """对已解析的文件节点做活授权复核（移动后路径变化时使用），枚举全部入口逐个试。

    返回 (是否通过, 授权上下文或拒绝原因码, 命中的入口路径)。
    任一独立合法路径通过即通过——撤销旧入口不影响独立路径。
    """
    paths = all_entry_paths_for_node(state, node_id)
    last_reason = R_PATH_NOT_FOUND
    for path in paths:
        try:
            ctx = check_read(state, user, path, now_ms)
            return True, ctx, path
        except Denied as exc:
            last_reason = exc.code
        except NotFound:
            continue
    return False, last_reason, None


def all_entry_paths_for_node(state, node_id):
    """列出到达某节点（通常是文件）的全部逻辑入口路径：真实根路径 + 每个兼容入口路径。"""
    node = state.nodes[node_id]
    if node["kind"] != "file":
        return []
    chain = _node_chain(state, node_id)
    real_path = "/" + "/".join(state.nodes[n]["name"] for n in chain)
    paths = [real_path]
    for entry in state.entries.values():
        target = entry["target"]
        if target == node_id:
            paths.append(f"/{entry['name']}")
        elif target in chain[:-1]:
            below = chain[chain.index(target) + 1:]
            paths.append("/" + "/".join([entry["name"]] + [state.nodes[n]["name"] for n in below]))
    return paths


def access_index(state, now_ms):
    """全量访问索引：{user: {material_id: {node_id, paths: [...]}}}。

    用于移动预览，比较每个读者经每个入口的可达性变化与唯一入口丧失。
    """
    index = {user: {} for user in state.users}
    file_nodes = [nid for nid, n in state.nodes.items() if n["kind"] == "file"]
    for user in state.users:
        for nid in file_nodes:
            good_paths = []
            for path in all_entry_paths_for_node(state, nid):
                try:
                    check_read(state, user, path, now_ms)
                    good_paths.append(path)
                except (Denied, NotFound):
                    continue
            if good_paths:
                material_id = state.nodes[nid]["material_id"]
                index[user][material_id] = {"node_id": nid, "paths": sorted(good_paths)}
    return index


def diff_access_index(before, after):
    """对比移动前后的访问索引，输出失去访问与失去唯一合法入口的清单。"""
    lost = []
    for user in before:
        for material_id, info in before[user].items():
            after_info = after.get(user, {}).get(material_id)
            if after_info is None:
                # 移动后再无任何可达入口：唯一合法入口（集合）丧失。
                lost.append({"user": user, "material_id": material_id,
                             "before_paths": info["paths"], "after_paths": [],
                             "removed_paths": list(info["paths"]),
                             "sole_entry_lost": True})
            elif set(after_info["paths"]) != set(info["paths"]):
                removed = sorted(set(info["paths"]) - set(after_info["paths"]))
                if removed:
                    lost.append({"user": user, "material_id": material_id,
                                 "before_paths": info["paths"],
                                 "after_paths": after_info["paths"],
                                 "removed_paths": removed,
                                 "sole_entry_lost": len(after_info["paths"]) == 0})
    return [x for x in lost if x["after_paths"] == [] or x.get("removed_paths")]
