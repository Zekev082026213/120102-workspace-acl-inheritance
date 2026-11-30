#!/usr/bin/env python3
"""可重复运行的双合成站端到端演练（真实建目录、改权限、开/续读会话、原子移动）。

用法：
    python3 -m service.demo                # 运行演练，运行目录在 .runs/demo-<时间戳>
    python3 -m service.demo --keep         # 演练后保留运行目录（默认保留）
    python3 -m service.demo --clean        # 演练前清空 .runs

演练全程只通过本地 HTTP 服务访问资料；普通用户没有文件区域的直接访问途径
（文件区域权限 0700，且客户端只持有 HTTP 客户端）。
"""

import argparse
import base64
import hashlib
import json
import os
import shutil
import threading
import time
import urllib.error
import urllib.request

from .clock import VirtualClock
from .server import serve
from .setup import CONTENT, build_world

RUNS_ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".runs")


class Client:
    def __init__(self, base):
        self.base = base
        self.lines = []

    def call(self, method, path, user=None, body=None, expect=None, note=""):
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if user:
            req.add_header("X-User", user)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                status, payload = resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            status, payload = exc.code, json.loads(exc.read().decode("utf-8"))
        ok = "OK " if (expect is None or status == expect) else "BAD"
        self.lines.append(f"[{ok}] {note or method + ' ' + path} -> {status}"
                          + ("" if status < 400 else f" {payload.get('error')}"))
        if expect is not None and status != expect:
            raise AssertionError(f"期望 {expect} 实得 {status}: {payload}")
        return status, payload

    def report(self):
        return "\n".join(self.lines)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def run_demo(run_dir):
    os.makedirs(run_dir, exist_ok=True)
    clock = VirtualClock()
    httpd, svc = serve(run_dir, clock=clock)
    world = build_world(svc)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    client = Client(f"http://127.0.0.1:{httpd.server_address[1]}")
    p = world["paths"]
    findings = {}
    try:
        # ========== 第 1 幕：共同约束（入口许可 × 资料范围） ==========
        client.lines.append("== 第1幕：入口许可与资料范围的共同约束 ==")
        _, body = client.call("GET", "/file?path=" + urllib.request.quote(p["schedule"]),
                              user="ops1", expect=200, note="east 运营读排班（双约束通过）")
        findings["schedule_sha256"] = hashlib.sha256(
            base64.b64decode(body["content_base64"])).hexdigest()
        client.call("GET", "/file?path=" + urllib.request.quote(p["schedule"]),
                    user="ops2", expect=403, note="west 运营走 East 入口被拒（入口约束）")
        client.call("GET", "/file?path=" + urllib.request.quote(p["handbook"]),
                    user="ops1", expect=403, note="east 运营读 West 手册被拒（入口约束）")
        client.call("GET", "/file?path=" + urllib.request.quote(p["safety"]),
                    user="ops1", expect=403, note="east 运营撞 restricted 阻断继承")
        _, body = client.call("GET", "/file?path=" + urllib.request.quote(p["safety"]),
                              user="r1", expect=200, note="audit 经开放工单读受限核对资料")
        findings["safety_sha256"] = hashlib.sha256(
            base64.b64decode(body["content_base64"])).hexdigest()

        # ========== 第 2 幕：兼容入口用自身入口许可，资料身份不变 ==========
        client.lines.append("")
        client.lines.append("== 第2幕：兼容入口 Current/Handbook 的独立许可 ==")
        client.call("GET", "/file?path=" + urllib.request.quote(p["current_schedule"]),
                    user="ops2", expect=403, note="west 走 Current 入口被入口许可拒绝")
        _, alias = client.call("GET", "/file?path=" + urllib.request.quote(p["current_schedule"]),
                               user="r2", expect=200, note="audit 经 Current 读到同一资料")
        _, real = client.call("GET", "/file?path=" + urllib.request.quote(p["schedule"]),
                              user="r2", expect=200, note="audit 经真实路径读同一资料")
        assert alias["material_id"] == real["material_id"], "兼容入口必须指向同一稳定资料"
        client.lines.append(f"    两条入口的 material_id 一致：{alias['material_id']}")

        # ========== 第 3 幕：到期例外（虚拟时钟快进，可重复） ==========
        client.lines.append("")
        client.lines.append("== 第3幕：到期例外（虚拟时钟快进） ==")
        now = clock.now_ms()
        # r2 暂时离开 audit 团队，使其对公告的访问只依赖下面的个人到期例外。
        client.call("POST", "/admin/membership/remove", user="admin",
                    body={"user": "r2", "group": "audit"}, expect=200,
                    note="r2 暂时离开 audit 团队")
        client.call("POST", "/admin/exception", user="admin",
                    body={"node_id": "dir-ops", "principal": "r2",
                          "until_ms": now + 30 * 60_000, "allow": True}, expect=200,
                    note="给 r2 公告目录的 30 分钟个人例外")
        client.call("GET", "/file?path=" + urllib.request.quote(p["bulletin"]),
                    user="r2", expect=200, note="例外有效期内 r2 可读公告")
        client.call("POST", "/admin/clock/advance", body={"minutes": 31}, expect=200,
                    note="虚拟时钟快进 31 分钟")
        client.call("GET", "/file?path=" + urllib.request.quote(p["bulletin"]),
                    user="r2", expect=403, note="例外到期后 r2 被拒（原因 entry_exception_expired）")
        # 恢复 r2 的 audit 团队供后续幕使用
        svc.state.upsert_user("r2", ["audit"])

        # ========== 第 4 幕：移动预览与过期预览保护 ==========
        client.lines.append("")
        client.lines.append("== 第4幕：移动预览、唯一入口预警、过期预览拒绝发布 ==")
        _, preview = client.call("POST", "/moves/plan", user="admin", expect=200,
                                 body={"moves": [{"node": "dir-ops", "new_parent": "root-west"}],
                                       "keep_entries": [],
                                       "new_entries": [{"id": "entry-ops-stale",
                                                        "target": "dir-ops", "name": "WestOpsStale",
                                                        "groups": ["west"]}]},
                                 note="预览：ops 目录并入 West 站（该预览稍后将过期）")
        token = preview["token"]
        sole = [(x["user"], x["material_id"]) for x in preview["report"]["sole_entry_losers"]]
        client.lines.append(f"    预览修订号 {preview['report']['revision']}，"
                           f"唯一入口丧失预警：{sorted(set(sole))}")
        findings["preview_sole_losers"] = sorted(set(sole))
        # 预览后发生组员调整 -> 修订推进 -> 旧预览不能发布
        client.call("POST", "/admin/membership/remove", user="admin",
                    body={"user": "r2", "group": "audit"}, expect=200,
                    note="预览后调整组员（模拟并发变更）")
        client.call("POST", "/moves/commit", user="admin", body={"token": token},
                    expect=409, note="过期预览被拒（stale_preview）")
        # 重新预览并提交
        _, preview2 = client.call("POST", "/moves/plan", user="admin", expect=200,
                                  body={"moves": [{"node": "dir-ops", "new_parent": "root-west"}],
                                        "keep_entries": [],
                                        "new_entries": [{"id": "entry-ops-west-demo2",
                                                         "target": "dir-ops",
                                                         "name": "WestOpsDemo2",
                                                         "groups": ["west", "audit"]}]},
                                  note="按新修订重新预览")
        client.call("POST", "/moves/commit", user="admin",
                    body={"token": preview2["token"]}, expect=200, note="原子移动生效")
        client.call("GET", "/file?path=" + urllib.request.quote(p["bulletin"]),
                    user="ops1", expect=404, note="移动后旧 East 物理路径已消失（404）")
        client.call("GET", "/file?path=/root-west/ops/bulletin.txt",
                    user="ops1", expect=403, note="east 运营在新路径上被入口许可拒绝（403）")
        _, body = client.call("GET", "/file?path=/WestOpsDemo2/bulletin.txt",
                              user="ops2", expect=200, note="west 经新兼容入口读公告")
        assert sha256_bytes(base64.b64decode(body["content_base64"])) == \
            sha256_bytes(CONTENT["mat-public"]), "移动后内容必须逐字节一致"
        client.lines.append("    公告移动后 SHA-256 与建库内容一致")

        # ========== 第 5 幕：受限资料不会因换路径变公开；独立路径不受入口撤销影响 ==========
        client.lines.append("")
        client.lines.append("== 第5幕：资料范围不随移动改变 + 独立合法路径保护 ==")
        # handoff 移到 West，新入口给 west+audit
        _, prev3 = client.call("POST", "/moves/plan", user="admin", expect=200,
                               body={"moves": [{"node": "dir-handoff",
                                                "new_parent": "root-west"}],
                                     "keep_entries": ["entry-current"],
                                     "new_entries": [{"id": "entry-hw-demo",
                                                      "target": "dir-handoff",
                                                      "name": "WestHandoffDemo",
                                                      "groups": ["west", "audit"]}]},
                               note="预览：handoff 并入 West 站，保留 Current 兼容入口")
        client.call("POST", "/moves/commit", user="admin",
                    body={"token": prev3["token"]}, expect=200, note="handoff 原子移动生效")
        client.call("GET", "/file?path=/WestHandoffDemo/restricted/safety-evidence.txt",
                    user="ops2", expect=403,
                    note="west 即使入口放行，仍被资料范围 material_scope_denied 拦截")
        # r2 的 audit 此前被移除，先恢复以便演示
        svc.state.upsert_user("r2", ["audit"])
        _, body = client.call(
            "GET", "/file?path=/WestHandoffDemo/restricted/safety-evidence.txt",
            user="r2", expect=200, note="audit 经新入口读受限资料，内容哈希不变")
        assert sha256_bytes(base64.b64decode(body["content_base64"])) == \
            findings["safety_sha256"]
        # 撤销 Current 兼容入口：独立的 WestHandoffDemo 路径不受影响
        client.call("POST", "/admin/entry/remove", user="admin",
                    body={"entry_id": "entry-current"}, expect=200, note="撤销旧兼容入口 Current")
        client.call("GET", "/file?path=" + urllib.request.quote(p["current_schedule"]),
                    user="r2", expect=404, note="旧兼容入口已消失")
        _, body = client.call(
            "GET", "/file?path=/WestHandoffDemo/restricted/safety-evidence.txt",
            user="r2", expect=200, note="独立合法路径仍可读取，未被误伤")

        # ========== 第 6 幕：长读会话、许可缩减拦截、钉住范围续读 ==========
        client.lines.append("")
        client.lines.append("== 第6幕：长读会话的明确允许范围与服务端拦截 ==")
        # 6a 钉住会话：撤销 WestHandoffDemo 兼容入口的 audit 许可后，
        # 活请求被拒，但钉住会话未交付字节仍按建立时明确允许的范围续读。
        _, opened = client.call("POST", "/sessions/open", user="r1", expect=200,
                                body={"path": "/WestHandoffDemo/schedule.txt", "pin": True},
                                note="r1 打开钉住长读会话")
        pin_token = opened["session"]["token"]
        client.call("POST", "/sessions/read", body={"token": pin_token, "length": 12},
                    expect=200, note="交付前 12 字节")
        # 用新入口替换旧入口：旧入口撤销，新入口只给 west（audit 活授权立即失效）。
        client.call("POST", "/admin/entry/add", user="admin",
                    body={"entry_id": "entry-hw-demo2", "target": "dir-handoff",
                          "name": "WestHandoffDemo2", "groups": ["west"]}, expect=200,
                    note="新建仅 west 可通行的兼容入口")
        client.call("POST", "/admin/entry/remove", user="admin",
                    body={"entry_id": "entry-hw-demo"}, expect=200,
                    note="撤销含 audit 许可的旧兼容入口（同一时刻完成替换）")
        client.call("GET", "/file?path=/WestHandoffDemo/schedule.txt",
                    user="r1", expect=404, note="r1 的旧入口路径已消失")
        client.call("GET", "/file?path=/WestHandoffDemo2/schedule.txt",
                    user="r1", expect=403, note="r1 在新入口上被入口许可拒绝（403）")
        st, body = client.call("POST", "/sessions/read",
                               body={"token": pin_token, "length": 9999}, expect=200,
                               note="钉住会话未交付部分继续交付（明确允许范围受保护）")
        client.call("GET", f"/session?token={pin_token}", expect=200,
                    note="查询会话实际结束位置")
        # 为 audit 建立指向 restricted 子树的独立合法入口（与 west 入口互不影响）。
        client.call("POST", "/admin/entry/add", user="admin",
                    body={"entry_id": "entry-audit-restricted", "target": "dir-restricted",
                          "name": "AuditRestricted", "groups": ["audit"]}, expect=200,
                    note="为 audit 建独立受限入口（经独立许可的其它路径仍可用）")
        # 6b 未钉住会话：关单后未交付部分在服务端拦截
        _, opened2 = client.call("POST", "/sessions/open", user="r1", expect=200,
                                 body={"path": "/AuditRestricted/safety-evidence.txt",
                                       "pin": False}, note="r1 打开普通（未钉住）长读")
        plain_token = opened2["session"]["token"]
        client.call("POST", "/sessions/read", body={"token": plain_token, "length": 16},
                    expect=200, note="普通会话先交付 16 字节")
        client.call("POST", "/admin/ticket/close", user="admin",
                    body={"ticket_id": "ticket-778"}, expect=200, note="关闭工单 778（资料级撤销）")
        st, blocked = client.call("POST", "/sessions/read",
                                  body={"token": plain_token, "length": 9999}, expect=403,
                                  note="未交付部分被服务端拦截，会话收口于已交付偏移")
        findings["blocked_end_offset"] = blocked["detail"]["end_offset"]
        _, ended = client.call("GET", f"/session?token={plain_token}", expect=200,
                               note="旧会话实际结束位置与原因入审计")
        findings["plain_session_end"] = {
            "offset": ended["session"]["offset"], "reason": ended["session"]["end_reason"]}

        # ========== 第 7 幕：并发读者与原子移动（不会读到两套版本） ==========
        client.lines.append("")
        client.lines.append("== 第7幕：并发读者与原子移动的一致性 ==")
        # 恢复工单与 handoff 许可，供并发读
        svc.state.open_ticket("ticket-778")
        svc.state.set_acl("dir-handoff", groups=["west", "audit"], inherit=True)
        svc.state.bump_revision()
        svc.state.persist()
        read_errors = []

        def reader_loop(rounds=20):
            c = Client(client.base)
            for _ in range(rounds):
                try:
                    st, body = c.call("GET",
                                      "/file?path=/AuditRestricted/safety-evidence.txt",
                                      user="r1")
                    if st == 200:
                        digest = sha256_bytes(base64.b64decode(body["content_base64"]))
                        if digest != findings["safety_sha256"]:
                            read_errors.append("内容哈希不一致")
                except AssertionError as exc:
                    read_errors.append(str(exc))
                time.sleep(0.005)

        t1 = threading.Thread(target=reader_loop)
        t2 = threading.Thread(target=reader_loop)
        t1.start(); t2.start()
        _, plan = client.call("POST", "/moves/plan", user="admin", expect=200,
                              body={"moves": [{"node": "dir-manual", "new_parent": "root-east"}],
                                    "keep_entries": ["entry-manual-alias"]},
                              note="并发期间规划另一处互依移动")
        client.call("POST", "/moves/commit", user="admin",
                    body={"token": plan["token"]}, expect=200, note="并发期间原子提交移动")
        t1.join(); t2.join()
        findings["concurrent_read_errors"] = read_errors
        client.lines.append(f"    并发读者 40 轮读取，异常数：{len(read_errors)}"
                            + ("（无矛盾版本）" if not read_errors else f" {read_errors}"))

        # ========== 第 8 幕：审计按资料/站点追查 ==========
        client.lines.append("")
        client.lines.append("== 第8幕：审计日志按资料与站点追查 ==")
        _, audit_safety = client.call(
            "GET", "/audit?material_id=mat-safety", expect=200,
            note="按受限资料追查全部授予/拒绝/会话事件")
        types = sorted({e["type"] for e in audit_safety["events"]})
        findings["safety_event_types"] = types
        client.lines.append(f"    mat-safety 事件类型：{types}")
        _, audit_west = client.call("GET", "/audit?site=west-site", expect=200,
                                    note="按 West 站追查事件")
        findings["west_site_event_count"] = len(audit_west["events"])
        _, denied = client.call("GET", "/audit?type=access_denied", expect=200,
                                note="汇总所有拒绝原因")
        reasons = sorted({e["reason"] for e in denied["events"]})
        findings["deny_reasons"] = reasons
        client.lines.append(f"    演练中出现的拒绝原因码：{reasons}")

        # 物理文件区域权限核对
        mode = oct(os.stat(run_dir).st_mode & 0o777)
        findings["run_dir_mode"] = mode
        client.lines.append(f"    运行目录权限：{mode}（普通用户无法绕过服务直接访问）")
        findings["tree"] = svc.describe_tree()
        return findings, client.report()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
        svc.close()


def main():
    parser = argparse.ArgumentParser(description="双合成站本地文件服务演练")
    parser.add_argument("--clean", action="store_true", help="运行前清空 .runs")
    args = parser.parse_args()
    if args.clean and os.path.isdir(RUNS_ROOT):
        shutil.rmtree(RUNS_ROOT)
    run_dir = os.path.join(RUNS_ROOT, "demo-" + time.strftime("%Y%m%d-%H%M%S"))
    findings, report = run_demo(run_dir)
    with open(os.path.join(run_dir, "demo-report.txt"), "w", encoding="utf-8") as fh:
        fh.write(report + "\n\n== 结构化结果 ==\n")
        fh.write(json.dumps(findings, ensure_ascii=False, indent=2, sort_keys=True))
    print(report)
    print("\n运行目录（含真实文件区域与审计日志）：", run_dir)
    print("审计日志：", os.path.join(run_dir, "audit.log.jsonl"))


if __name__ == "__main__":
    main()
