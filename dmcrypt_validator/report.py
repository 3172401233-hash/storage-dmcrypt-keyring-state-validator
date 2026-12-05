"""Human-readable Chinese rendering and JSON serialization for reports."""

from __future__ import annotations
import json
from typing import Any, Dict

SEVERITY_LABEL = {
    "critical": "严重",
    "error": "错误",
    "warning": "警告",
    "info": "信息",
}

VERDICT_LABEL = {
    "match": "与头部权威一致",
    "stale": "旧密钥（已轮换）",
    "unverified": "无权威可比对",
    "unresolved-key": "密钥无法解析",
}

STATUS_LABEL = {
    "OK": "正常（单映射且密钥一致）",
    "DIVERGENT": "密钥分歧（错误加密状态）",
    "DUPLICATE": "同密钥重复映射",
    "STALE": "单映射但密钥过期",
    "UNVERIFIED": "无法验证",
    "NO_MAPPING": "无活动映射",
}

STEP_STATUS_LABEL = {
    "pending": "待执行",
    "satisfied": "已满足",
    "manual": "人工验证/操作",
}


def report_to_json(report):
    if hasattr(report, "to_dict"):
        payload = report.to_dict()
    else:
        payload = report
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


def render_text(report):
    data = report.to_dict() if hasattr(report, "to_dict") else report
    lines = []
    summary = data["summary"]

    lines.append("=" * 78)
    lines.append("dm-crypt 状态验证报告：%s" % (data.get("scenario") or "(未命名场景)"))
    lines.append("=" * 78)
    lines.append(
        "事件序号 {replay_seq} | 映射 {mappings_active}/{mappings_total} 活动 | "
        "设备 {devices_registered} | 冲突设备 {conflict_devices}".format(**summary)
    )
    lines.append(
        "发现：严重 {critical} / 错误 {errors} / 警告 {warnings}；"
        "总体判定：{health}".format(
            health="通过（无严重/错误）" if summary["healthy"] else "存在必须处理的冲突/错误",
            **summary)
    )

    lines.append("")
    lines.append("-" * 78)
    lines.append("一、每份 mapping 的有效密钥与块设备归属")
    lines.append("-" * 78)
    for view in data["mapping_views"]:
        state_tag = "存在" if view["exists"] else "已移除"
        suspend_tag = "suspended" if view["suspended"] else "active"
        lines.append(
            "● %(name)s  %(devnode)s  [%(state_tag)s, %(suspend_tag)s]" % {
                "name": view["name"], "devnode": view["devnode"],
                "state_tag": state_tag, "suspend_tag": suspend_tag,
            }
        )
        ownership = view.get("backing_canonical") or view["backing"]
        paths = ", ".join(view.get("backing_paths") or [view["backing"]])
        lines.append("  块设备归属 : %s" % ownership)
        lines.append("  路径别名   : %s" % paths)
        if view.get("luks_uuid"):
            lines.append("  LUKS UUID  : %s" % view["luks_uuid"])
        if view.get("dm_uuid"):
            identity = view.get("identity") or {}
            major_minor = ""
            if identity.get("major") is not None:
                major_minor = "  dev=%s:%s" % (identity.get("major"), identity.get("minor"))
            lines.append("  DM 标识    : %s%s" % (view["dm_uuid"], major_minor))
        lines.append(
            "  有效密钥   : fp=%s  来源=%s" % (view["key_fp"] or "<none>", view["key_source"])
        )
        if view.get("keyring_id"):
            lines.append(
                "  keyring    : %s (%s) 当前 fp=%s 状态=%s" % (
                    view["keyring_id"], view.get("keyring_description") or "-",
                    view.get("keyring_current_fp") or "<none>",
                    view.get("keyring_status") or "-")
            )
        lines.append(
            "  密钥判定   : %s（权威 fp=%s，来源 %s）" % (
                VERDICT_LABEL.get(view["key_verdict"], view["key_verdict"]),
                view.get("authority_key_fp") or "<none>",
                view.get("authority_source") or "unknown")
        )
        if view.get("via_path"):
            lines.append("  打开路径   : %s" % view["via_path"])
        mounts = view.get("active_mountpoints") or []
        lines.append("  活动挂载   : %s" % (", ".join(mounts) if mounts else "(无)"))
        if view.get("shared_backing_with"):
            lines.append("  共享后端   : 与 %s 引用同一设备"
                         % ", ".join(view["shared_backing_with"]))
        for failure in view.get("suspend_failures") or []:
            lines.append("  suspend 失败: seq=%s error=%s"
                         % (failure.get("seq"), failure.get("error")))
        lines.append("")

    lines.append("-" * 78)
    lines.append("二、冲突映射")
    lines.append("-" * 78)
    if not data["conflicts"]:
        lines.append("未发现同一后端上的多份活动映射。")
    for index, conflict in enumerate(data["conflicts"], 1):
        lines.append("[冲突 %d] %s（%s） 严重度=%s 类型=%s" % (
            index, conflict["device"], conflict.get("luks_uuid") or "-",
            SEVERITY_LABEL.get(conflict["severity"], conflict["severity"]),
            "密钥分歧" if conflict["kind"] == "key-divergence" else "同密钥重复"))
        lines.append("  映射       : %s" % ", ".join(conflict["mappings"]))
        lines.append("  dev 节点   : %s" % ", ".join(conflict.get("devnodes") or []))
        for fp, names in conflict["key_groups"].items():
            lines.append("  密钥组 %-18s -> %s" % (fp, ", ".join(names)))
        lines.append("  权威密钥   : %s（%s）" % (
            conflict.get("authority_key_fp") or "<none>",
            conflict.get("authority_source")))
        lines.append("  当前密钥映射: %s" % (", ".join(conflict["current_mappings"]) or "(无)"))
        lines.append("  过期密钥映射: %s" % (", ".join(conflict["stale_mappings"]) or "(无)"))
        lines.append("  说明       : %s" % conflict["summary"])
    lines.append("")

    lines.append("-" * 78)
    lines.append("三、错误加密状态")
    lines.append("-" * 78)
    for state in data["encryption"]:
        lines.append("● 设备 %s  状态=%s" % (
            state["device"], STATUS_LABEL.get(state["status"], state["status"])))
        lines.append("  头部权威 fp: %s | keyring fp: %s" % (
            state.get("header_key_fp") or "<none>",
            state.get("keyring_key_fp") or "<none>"))
        lines.append("  映射密钥   : %s" % state.get("mapping_keys"))
        if state.get("codes"):
            lines.append("  关联错误码 : %s" % ", ".join(state["codes"]))
    lines.append("")

    lines.append("-" * 78)
    lines.append("四、检测到的问题（按严重度排序）")
    lines.append("-" * 78)
    if not data["findings"]:
        lines.append("无 finding。")
    for finding in data["findings"]:
        lines.append("[%s][%s] %s" % (
            SEVERITY_LABEL.get(finding["severity"], finding["severity"]),
            finding["code"], finding["title"]))
        lines.append("    %s" % finding["detail"])
    lines.append("")

    lines.append("-" * 78)
    lines.append("五、恢复顺序（依赖排序；status=已满足 的步骤反映晚卸载等既成事实）")
    lines.append("-" * 78)
    for step in data["recovery"]:
        lines.append("%2d. [%s] %s -> %s" % (
            step["order"],
            STEP_STATUS_LABEL.get(step["status"], step["status"]),
            step["action"], step["title"]))
        if step.get("command"):
            lines.append("    命令: %s" % step["command"])
        lines.append("    依据: %s" % step["rationale"])

    lines.append("=" * 78)
    lines.append("提示: 本报告由事件流模型计算得出，不实际执行 dmsetup/keyctl/mount；")
    lines.append("      按第五部分顺序在真实主机执行，并在重启后重新校验。")
    lines.append("=" * 78)
    return "\n".join(lines)
