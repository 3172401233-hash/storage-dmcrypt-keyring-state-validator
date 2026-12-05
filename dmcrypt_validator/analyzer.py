"""Analyze a replayed :class:`SystemState` into a verification report.

The analyzer is purely declarative: it never mutates state.  For every
mapping it computes the *effective key* (the fingerprint snapshotted in the
dm table at create time), resolves block-device ownership through canonical
device paths, and emits:

* ``mapping_views`` -- per-mapping key verdict / ownership / mounts;
* ``conflicts``      -- groups of active mappings sharing one backing device;
* ``encryption``     -- per-device encryption-state status and codes;
* ``findings``       -- all detected errors/warnings with stable codes;
* ``recovery``       -- ordered recovery steps from :mod:`recovery`.
"""

from __future__ import annotations
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from .engine import authority_for
from .model import (
    SEVERITY_ORDER,
    F_CONFLICT_DUAL_MAPPING,
    F_KEY_DIVERGENCE,
    F_STALE_KEY,
    F_KEY_UNRESOLVED,
    F_KEYRING_REMOVED,
    F_KEYRING_DRIFT,
    F_KEYRING_HEADER_DESYNC,
    F_MOUNT_COMPETITION,
    F_MOUNTPOINT_OVERMOUNT,
    F_MOUNT_SUSPENDED,
    F_MOUNT_REMOVED_MAPPING,
    F_SUSPEND_FAILED,
    F_PATH_UNRESOLVED,
    F_PATH_MAPPING_MISMATCH,
    F_MAPPING_REMOVED_WITH_MOUNTS,
    F_INPUT_DIAGNOSTIC,
    SEV_CRITICAL,
    SEV_ERROR,
    SEV_WARNING,
    ST_OK,
    ST_DIVERGENT,
    ST_DUPLICATE,
    ST_STALE,
    ST_UNVERIFIED,
    ST_NO_MAPPING,
    Report,
)
from .recovery import build_recovery_plan


def _add(findings, code, severity, title, detail, **refs):
    findings.append({
        "code": code,
        "severity": severity,
        "title": title,
        "detail": detail,
        "refs": refs,
    })


def _active_mounts_for(state, mapping_name):
    return [mount for mount in state.mounts if mount.active and mount.mapping == mapping_name]


def analyze(state, preferred_survivor=None, persistence=None):
    findings: List[Dict[str, Any]] = []

    mappings = list(state.mappings.values())
    active_mappings = [m for m in mappings if m.exists]
    active_mounts = [m for m in state.mounts if m.active]

    # -- canonical device grouping -----------------------------------------
    groups: Dict[str, List[Any]] = {}
    device_by_key: Dict[str, Any] = {}
    for mapping in active_mappings:
        device = state.devices.get(mapping.backing)
        key = device.id if device is not None else mapping.backing
        groups.setdefault(key, []).append(mapping)
        if device is not None:
            device_by_key[key] = device

    shared_with: Dict[str, List[str]] = {m.name: [] for m in active_mappings}
    for key, group in groups.items():
        names = [m.name for m in group]
        for mapping in group:
            shared_with[mapping.name] = [n for n in names if n != mapping.name]

    # -- per-mapping views --------------------------------------------------
    views: List[Dict[str, Any]] = []
    verdict_by_name: Dict[str, str] = {}
    authority_by_key: Dict[str, tuple] = {}
    for key, device in device_by_key.items():
        authority_by_key[key] = authority_for(state, device)
    for mapping in mappings:
        device = state.devices.get(mapping.backing)
        key = device.id if device is not None else mapping.backing
        auth_fp, auth_source = authority_by_key.get(key, (None, "unknown"))
        entry = state.keyring.get(mapping.keyring_id) if mapping.keyring_id else None
        if mapping.key_fp is None:
            verdict = "unresolved-key"
        elif auth_fp is None:
            verdict = "unverified"
        elif mapping.key_fp == auth_fp:
            verdict = "match"
        else:
            verdict = "stale"
        verdict_by_name[mapping.name] = verdict
        mounts = _active_mounts_for(state, mapping.name)
        views.append({
            "name": mapping.name,
            "devnode": mapping.devnode,
            "exists": mapping.exists,
            "backing": mapping.backing,
            "backing_canonical": device.id if device is not None else None,
            "backing_paths": list(device.paths) if device is not None else [],
            "luks_uuid": device.luks_uuid if device is not None else None,
            "dm_uuid": mapping.dm_uuid,
            "identity": {"major": mapping.dev_major, "minor": mapping.dev_minor},
            "key_fp": mapping.key_fp,
            "key_source": mapping.key_source,
            "keyring_id": mapping.keyring_id,
            "keyring_description": entry.description if entry is not None else None,
            "keyring_status": entry.status if entry is not None else None,
            "keyring_current_fp": entry.key_fp if entry is not None else None,
            "key_verdict": verdict,
            "authority_key_fp": auth_fp,
            "authority_source": auth_source,
            "suspended": mapping.suspended,
            "created_seq": mapping.created_seq,
            "via_path": mapping.via_path,
            "active_mountpoints": [m.mountpoint for m in mounts],
            "suspend_failures": [asdict(a) for a in mapping.suspend_attempts if not a.ok],
            "shared_backing_with": shared_with.get(mapping.name, []),
        })

    # -- conflicts + device encryption states -------------------------------
    conflicts: List[Dict[str, Any]] = []
    encryption: List[Dict[str, Any]] = []

    for key in sorted(groups):
        group = sorted(groups[key], key=lambda m: m.created_seq)
        device = device_by_key.get(key)
        auth_fp, auth_source = authority_for(state, device)
        key_groups: Dict[str, List[str]] = {}
        for mapping in group:
            key_groups.setdefault(mapping.key_fp or "<unresolved>", []).append(mapping.name)
        stale_names = [m.name for m in group if verdict_by_name.get(m.name) == "stale"]
        current_names = [m.name for m in group if verdict_by_name.get(m.name) == "match"]
        codes: List[str] = []

        if len(group) >= 2:
            divergence = len(key_groups) > 1
            kind = "key-divergence" if divergence else "duplicate-same-key"
            severity = SEV_CRITICAL if divergence else SEV_ERROR
            summary = (
                "设备 %s 上同时存在 %d 份活动映射 %s；有效密钥分组 %s"
                % (key, len(group), [m.name for m in group], key_groups)
            )
            if divergence:
                summary += "；缓存密钥不一致，旧映射解密出错误明文"
            else:
                summary += "；密钥相同但两份 dm 映射重复占用同一后端"
            conflicts.append({
                "device": key,
                "luks_uuid": device.luks_uuid if device is not None else None,
                "mappings": [m.name for m in group],
                "devnodes": [m.devnode for m in group],
                "key_groups": key_groups,
                "authority_key_fp": auth_fp,
                "authority_source": auth_source,
                "stale_mappings": stale_names,
                "current_mappings": current_names,
                "kind": kind,
                "severity": severity,
                "summary": summary,
            })
            _add(
                findings, F_CONFLICT_DUAL_MAPPING, SEV_ERROR,
                "同一后端块设备存在多份 dm-crypt 映射",
                "设备 %s（%s）被映射 %s 同时引用；块设备归属不唯一。"
                % (key, device.paths if device is not None else [],
                   [m.name for m in group]),
                device=key, mappings=[m.name for m in group],
            )
            codes.append(F_CONFLICT_DUAL_MAPPING)
            if divergence:
                _add(
                    findings, F_KEY_DIVERGENCE, SEV_CRITICAL,
                    "冲突映射缓存了不同的主密钥（错误加密状态）",
                    "映射 %s 的有效密钥指纹分组为 %s；LUKS 头部权威密钥为 %s（来源 %s）。"
                    "使用旧密钥的映射看到的是轮换前密文/错误解密结果，两份映射不能互为"
                    "同一文件系统视图。"
                    % ([m.name for m in group], key_groups, auth_fp, auth_source),
                    device=key, key_groups=key_groups, authority_key_fp=auth_fp,
                    stale_mappings=stale_names,
                )
                codes.append(F_KEY_DIVERGENCE)

        # Per-mapping key findings (active mappings only).
        for mapping in group:
            verdict = verdict_by_name[mapping.name]
            entry = state.keyring.get(mapping.keyring_id) if mapping.keyring_id else None
            if verdict == "stale":
                _add(
                    findings, F_STALE_KEY, SEV_ERROR,
                    "mapping %s 仍缓存已轮换的旧主密钥" % mapping.name,
                    "mapping %s（%s）创建于 seq=%s，缓存有效密钥 %s；设备 %s 当前权威密钥 "
                    "%s。keyring 更换/删除不会更新 dm 表中已缓存的密钥，因此该映射"
                    "表面仍 active、status 正常，实际处于错误加密状态。"
                    % (mapping.name, mapping.devnode, mapping.created_seq,
                       mapping.key_fp, key, auth_fp),
                    mapping=mapping.name, key_fp=mapping.key_fp,
                    authority_key_fp=auth_fp, seq=mapping.created_seq,
                )
                codes.append(F_STALE_KEY)
            elif verdict == "unresolved-key":
                _add(
                    findings, F_KEY_UNRESOLVED, SEV_ERROR,
                    "mapping %s 无法解析有效密钥" % mapping.name,
                    "mapping %s 既无内联密钥也找不到 keyring 条目，无法验证其加密状态。"
                    % mapping.name, mapping=mapping.name, seq=mapping.created_seq,
                )
                codes.append(F_KEY_UNRESOLVED)

            if entry is not None:
                if entry.status == "removed":
                    _add(
                        findings, F_KEYRING_REMOVED, SEV_WARNING,
                        "keyring 条目 %s 已被 key remove，但 mapping %s 仍在使用缓存密钥"
                        % (entry.id, mapping.name),
                        "条目 %s（描述 %s，指纹 %s）于 seq=%s 移除；mapping %s 的 dm 表"
                        "已复制密钥，移除 keyring 不会使其失效——这正是旧映射‘看起来有效’"
                        "的原因。"
                        % (entry.id, entry.description, entry.key_fp, entry.removed_seq,
                           mapping.name),
                        mapping=mapping.name, keyring=entry.id, seq=entry.removed_seq,
                    )
                elif entry.key_fp != mapping.key_fp:
                    _add(
                        findings, F_KEYRING_DRIFT, SEV_WARNING,
                        "keyring 已轮换而 mapping %s 保留旧缓存密钥" % mapping.name,
                        "mapping %s 创建时快照密钥 %s（来源 %s）；keyring 条目 %s "
                        "当前载荷指纹为 %s（最近更新 seq=%s）。运行态有效密钥以 mapping "
                        "缓存为准。"
                        % (mapping.name, mapping.key_fp, mapping.key_source, entry.id,
                           entry.key_fp, entry.updated_seq),
                        mapping=mapping.name, keyring=entry.id,
                        cached_key_fp=mapping.key_fp, current_key_fp=entry.key_fp,
                    )

        # Keyring/header desync for present entries bound to this device.
        if device is not None and device.header_key_fp:
            for entry in state.keyring.values():
                if entry.status != "present" or not entry.key_fp:
                    continue
                from .engine import entry_bound_to_device
                if entry_bound_to_device(entry, device) and entry.key_fp != device.header_key_fp:
                    _add(
                        findings, F_KEYRING_HEADER_DESYNC, SEV_ERROR,
                        "keyring 当前密钥与 LUKS 头部不一致：%s" % entry.id,
                        "条目 %s 指纹 %s，而设备 %s 头部权威指纹 %s；后续新 open 会使用"
                        "错误密钥。"
                        % (entry.id, entry.key_fp, key, device.header_key_fp),
                        device=key, keyring=entry.id,
                    )
                    codes.append(F_KEYRING_HEADER_DESYNC)

        # Device encryption status.
        distinct_fps = {m.key_fp for m in group}
        if len(group) == 0:
            status = ST_NO_MAPPING
        elif any(verdict_by_name[m.name] == "stale" for m in group):
            status = ST_DIVERGENT if len(distinct_fps) > 1 else ST_STALE
        elif len(group) >= 2 and len(distinct_fps) == 1:
            status = ST_DUPLICATE
        elif len(group) == 1 and verdict_by_name[group[0].name] == "match":
            status = ST_OK
        else:
            status = ST_UNVERIFIED
        keyring_fp = None
        for entry in state.keyring.values():
            if entry.status == "present" and entry.key_fp and device is not None:
                from .engine import entry_bound_to_device
                if entry_bound_to_device(entry, device):
                    keyring_fp = entry.key_fp
                    break
        encryption.append({
            "device": key,
            "luks_uuid": device.luks_uuid if device is not None else None,
            "header_key_fp": device.header_key_fp if device is not None else None,
            "keyring_key_fp": keyring_fp,
            "mapping_keys": {m.name: m.key_fp for m in group},
            "key_verdicts": {m.name: verdict_by_name[m.name] for m in group},
            "status": status,
            "codes": sorted(set(codes)),
        })

    # Devices with mappings whose backing could not be canonicalised.
    for mapping in active_mappings:
        if mapping.backing not in groups or state.devices.get(mapping.backing) is None:
            if not any(e["device"] == mapping.backing for e in encryption):
                encryption.append({
                    "device": mapping.backing,
                    "luks_uuid": mapping.dm_uuid,
                    "header_key_fp": None,
                    "keyring_key_fp": None,
                    "mapping_keys": {mapping.name: mapping.key_fp},
                    "key_verdicts": {mapping.name: verdict_by_name.get(mapping.name, "unverified")},
                    "status": ST_UNVERIFIED,
                    "codes": [F_PATH_UNRESOLVED],
                })

    # -- Mount competition --------------------------------------------------
    by_mountpoint: Dict[str, List[Any]] = {}
    for mount in active_mounts:
        by_mountpoint.setdefault(mount.mountpoint, []).append(mount)
    for mountpoint, mounts in sorted(by_mountpoint.items()):
        mapping_names = sorted({m.mapping for m in mounts})
        if len(mounts) > 1 or len(mapping_names) > 1:
            _add(
                findings, F_MOUNTPOINT_OVERMOUNT, SEV_ERROR,
                "挂载点 %s 被多份映射重复挂载" % mountpoint,
                "挂载点 %s 上有活动挂载记录：%s；Linux 会叠加挂载，后挂载者遮蔽前者，"
                "容易造成写入落到错误映射。"
                % (mountpoint, [{"mapping": m.mapping, "seq": m.mounted_seq} for m in mounts]),
                mountpoint=mountpoint, mappings=mapping_names,
            )

    mounts_by_backing: Dict[str, List[Any]] = {}
    for mount in active_mounts:
        mapping = state.mappings.get(mount.mapping)
        if mapping is None or not mapping.exists:
            _add(
                findings, F_MOUNT_REMOVED_MAPPING, SEV_ERROR,
                "挂载 %s 指向已不存在的 mapping %s" % (mount.mountpoint, mount.mapping),
                "mount 记录仍 active，但 mapping %s 已移除。"
                % (mount.mapping,), mountpoint=mount.mountpoint, mapping=mount.mapping,
            )
            continue
        if mapping.suspended:
            _add(
                findings, F_MOUNT_SUSPENDED, SEV_ERROR,
                "挂载 %s 位于 suspended 映射 %s 上" % (mount.mountpoint, mapping.name),
                "mapping %s 处于 suspend 状态；对该挂载的 I/O 会阻塞，挂载/访问顺序"
                "错误时表现为卡顿或超时。" % (mapping.name,),
                mountpoint=mount.mountpoint, mapping=mapping.name,
            )
        device = state.devices.get(mapping.backing)
        backing_key = device.id if device is not None else mapping.backing
        mounts_by_backing.setdefault(backing_key, []).append(mount)

    for backing_key, mounts in sorted(mounts_by_backing.items()):
        mapping_names = sorted({m.mapping for m in mounts})
        if len(mapping_names) >= 2:
            points = sorted({m.mountpoint for m in mounts})
            _add(
                findings, F_MOUNT_COMPETITION, SEV_ERROR,
                "同一设备的不同映射存在挂载竞争",
                "后端 %s 上的映射 %s 分别挂载于 %s；配合密钥分歧时，两个挂载视图"
                "指向不同加密状态，是数据损坏与‘双份有效映射’的直接风险。"
                % (backing_key, mapping_names,
                   [{"mountpoint": m.mountpoint, "mapping": m.mapping} for m in mounts]),
                device=backing_key, mappings=mapping_names, mountpoints=points,
            )

    # -- Suspend failures ----------------------------------------------------
    for mapping in active_mappings:
        failures = [a for a in mapping.suspend_attempts if not a.ok]
        if not failures:
            continue
        last = mapping.suspend_attempts[-1]
        if not last.ok:
            holders = [m.mountpoint for m in _active_mounts_for(state, mapping.name)]
            _add(
                findings, F_SUSPEND_FAILED, SEV_WARNING,
                "mapping %s 的 suspend 失败且尚未重试成功" % mapping.name,
                "最近一次 suspend（seq=%s）失败：%s。%s"
                % (last.seq, last.error or "unknown",
                   ("当前仍有活动挂载/持有者：%s；应先卸载再重试。" % holders)
                   if holders else "当前无活动挂载，可按恢复顺序重试 suspend。"),
                mapping=mapping.name, seq=last.seq, error=last.error,
                active_mountpoints=holders,
            )

    # -- Path events ---------------------------------------------------------
    seen_unresolved = set()
    for observation in state.path_events:
        if not observation.resolved and observation.path not in seen_unresolved:
            seen_unresolved.add(observation.path)
            _add(
                findings, F_PATH_UNRESOLVED, SEV_WARNING,
                "路径事件无法解析到设备：%s" % observation.path,
                "路径事件 %s（action=%s，target=%s，seq=%s）无法在已注册 device/path "
                "索引中解析；可能是 udev 事件早于 device 注册或路径拼写错误。"
                % (observation.path, observation.action, observation.target,
                   observation.seq),
                path=observation.path, seq=observation.seq,
            )
        if observation.mapping:
            mapping = state.mappings.get(observation.mapping)
            if (mapping is not None and observation.canonical
                    and mapping.backing in state.devices
                    and observation.canonical != mapping.backing):
                _add(
                    findings, F_PATH_MAPPING_MISMATCH, SEV_WARNING,
                    "路径事件与 mapping 后端归属不一致：%s" % observation.path,
                    "路径 %s 解析到 %s，但 mapping %s 的表后端是 %s。"
                    % (observation.path, observation.canonical, mapping.name,
                       mapping.backing),
                    path=observation.path, mapping=mapping.name,
                    path_device=observation.canonical, mapping_device=mapping.backing,
                    seq=observation.seq,
                )

    # -- Engine diagnostics (event-level errors) -----------------------------
    for diagnostic in state.diagnostics:
        code = diagnostic.code
        if code == "MAPPING_REMOVED_WITH_HOLDERS":
            _add(findings, F_MAPPING_REMOVED_WITH_MOUNTS, SEV_ERROR,
                 "mapping 在仍有挂载时被移除", diagnostic.message,
                 seq=diagnostic.seq)
        elif code in ("PATH_UNRESOLVED",):
            continue  # already derived from path observations
        else:
            _add(findings, F_INPUT_DIAGNOSTIC, SEV_ERROR,
                 "事件处理诊断：%s" % code, diagnostic.message, seq=diagnostic.seq,
                 diagnostic_code=code)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9),
                                 f["refs"].get("seq") or 0, f["code"]))

    plan = build_recovery_plan(state, preferred_survivor=preferred_survivor,
                               persistence=persistence)
    recovery = [asdict(step) for step in plan]

    severity_counts = {"critical": 0, "error": 0, "warning": 0, "info": 0}
    for finding in findings:
        severity_counts[finding["severity"]] = severity_counts.get(finding["severity"], 0) + 1

    summary = {
        "scenario": state.scenario.get("title") or state.scenario.get("scenario"),
        "replay_seq": state.seq,
        "mappings_total": len(mappings),
        "mappings_active": len(active_mappings),
        "devices_registered": len(state.devices),
        "conflict_devices": len(conflicts),
        "conflict_count": len(conflicts),
        "mounts_active": len(active_mounts),
        "path_events": len(state.path_events),
        "findings_total": len(findings),
        "critical": severity_counts["critical"],
        "errors": severity_counts["error"],
        "warnings": severity_counts["warning"],
        "info": severity_counts["info"],
        "healthy": severity_counts["critical"] == 0 and severity_counts["error"] == 0,
    }

    return Report(
        scenario=state.scenario.get("title") or state.scenario.get("scenario"),
        replay_seq=state.seq,
        summary=summary,
        mapping_views=views,
        conflicts=conflicts,
        encryption=encryption,
        findings=findings,
        recovery=recovery,
    )
