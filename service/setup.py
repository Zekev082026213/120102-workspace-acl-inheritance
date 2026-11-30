"""构建可重复的双合成站演练环境（全部通过服务 API 与真实文件操作建立）。

站点：
  East 站  /root-east（团队 east），West 站 /root-west（团队 west），审计团队 audit。
目录许可覆盖：继承的团队许可、阻断继承（inherit=false）、到期例外（个人/团队）。
资料带不随移动改变的可读范围；受限核对资料绑定工单，工单关闭即失权。
"""

from .core import FileService

# 固定内容与字节长度，演练后可逐字节核对。
CONTENT = {
    "mat-schedule": "EAST-WEST 联合排班表（合成）\n班次 A：ops1；班次 B：ops2\n".encode("utf-8"),
    "mat-safety": ("受限核对资料 safety-evidence（合成）\n"
                   "证据编号 SE-001..SE-040，每编号 8 字节，供长读分块验证。\n").encode("utf-8"),
    "mat-handbook": "West 站操作手册（合成），仅 west 团队可读。\n".encode("utf-8"),
    "mat-public": "跨站公告（合成），east/west/audit 均可读。\n".encode("utf-8"),
}


def build_world(service: FileService):
    s = service.state
    now = service.clock.now_ms()

    # ---------- 用户：运营组、审计、管理员 ----------
    s.upsert_user("ops1", ["east"])
    s.upsert_user("ops2", ["west"])
    s.upsert_user("r1", ["audit"])
    s.upsert_user("r2", ["audit"])
    s.upsert_user("admin", ["east"], admin=True)

    # ---------- 两个站点根 ----------
    s.create_root("root-east", "root-east", site="east-site")
    s.create_root("root-west", "root-west", site="west-site")

    # ---------- East 站目录与资料 ----------
    s.create_dir("dir-handoff", "root-east", "handoff")
    s.create_dir("dir-restricted", "dir-handoff", "restricted")
    s.create_dir("dir-ops", "root-east", "ops")

    s.register_material("mat-schedule", ["east", "west", "audit"])
    s.create_file("file-schedule", "dir-handoff", "schedule.txt",
                  "mat-schedule", CONTENT["mat-schedule"])

    s.open_ticket("ticket-778")
    s.register_material("mat-safety", ["audit"], ticket_id="ticket-778")
    # 较长的受限资料，用于长读分块；追加合成证据行。
    safety = CONTENT["mat-safety"] + b"".join(
        f"SE-{i:03d}-OK\n".encode("utf-8") for i in range(1, 41))
    CONTENT["mat-safety"] = safety
    s.create_file("file-safety", "dir-restricted", "safety-evidence.txt",
                  "mat-safety", safety)

    s.register_material("mat-public", ["east", "west", "audit"])
    s.create_file("file-public", "dir-ops", "bulletin.txt",
                  "mat-public", CONTENT["mat-public"])

    # ---------- West 站目录与资料 ----------
    s.create_dir("dir-manual", "root-west", "manual")
    s.register_material("mat-handbook", ["west"])
    s.create_file("file-handbook", "dir-manual", "handbook.txt",
                  "mat-handbook", CONTENT["mat-handbook"])

    # ---------- 目录许可：继承 + 阻断继承 ----------
    # 根许可按团队放行；audit 可读 East 根（审核需要）。
    s.set_acl("root-east", groups=["east", "audit"], inherit=True)
    s.set_acl("root-west", groups=["west"], inherit=True)
    # handoff 仅继承根许可（east/audit 来自根）；west 不在这里出现，
    # 以便演练"资料范围允许但入口不允许"的共同约束。
    s.set_acl("dir-handoff", groups=[], inherit=True)
    # restricted 阻断继承：祖先的 east/audit/west 一律不传递，只保留 audit。
    s.set_acl("dir-restricted", groups=["audit"], inherit=False)
    # ops 目录仅继承 east。
    s.set_acl("dir-ops", groups=[], inherit=True)
    s.set_acl("dir-manual", groups=[], inherit=True)

    # ---------- 到期例外：r1 对 handoff 的个人通行，30 分钟后到期 ----------
    s.add_exception("dir-handoff", until_ms=now + 30 * 60_000,
                    principal="r1", allow=True)

    # ---------- 兼容入口：East 合并调整期间保留的旧入口 Current -> handoff ----------
    s.add_entry("entry-current", "dir-handoff", "Current", groups=["east", "audit"])
    # 一个独立合法的 West 兼容入口，指向 West 手册。
    s.add_entry("entry-manual-alias", "dir-manual", "Handbook", groups=["west"])

    s.bump_revision()
    s.persist()
    return {
        "paths": {
            "schedule": "/root-east/handoff/schedule.txt",
            "safety": "/root-east/handoff/restricted/safety-evidence.txt",
            "bulletin": "/root-east/ops/bulletin.txt",
            "handbook": "/root-west/manual/handbook.txt",
            "current_schedule": "/Current/schedule.txt",
            "current_safety": "/Current/restricted/safety-evidence.txt",
            "handbook_alias": "/Handbook/handbook.txt",
        },
        "materials": dict(CONTENT),
    }
