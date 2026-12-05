"""Ordered, state-aware recovery plan for conflicting dm-crypt mappings.

The planner turns the analyzed state into a safe teardown/bring-up order:

1. unmount every holder of the retired (stale/duplicate) mapping -- a late
   unmount already recorded is reported as ``satisfied`` instead of repeated;
2. retry ``suspend`` after mounts are gone (a previous suspend failure is
   carried into the step rationale);
3. remove the retired mapping;
4. unlink retired keyring entries only when no kept mapping references them;
5. resume the surviving mapping if needed;
6. re-mount the business mountpoint onto the surviving mapping;
7. verify keys/ownership and harden crypttab/fstab against reboot replay.

Every actionable step carries an ``event`` dict so the plan can be replayed
through :func:`dmcrypt_validator.engine.replay` in tests.
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional

from .engine import authority_for
from .model import RecoveryStep


def _step_get(step, name, default=None):
    if isinstance(step, RecoveryStep):
        return getattr(step, name, default)
    return step.get(name, default)


def plan_to_events(plan):
    """Extract replayable event dicts from pending plan steps in order."""
    events = []
    for step in plan:
        status = _step_get(step, "status")
        event = _step_get(step, "event")
        if status == "pending" and event:
            events.append(dict(event))
    return events


def _active_mounts(state, mapping_name):
    return [m for m in state.mounts if m.active and m.mapping == mapping_name]


def _latest_mount_by_point(state, mapping_name):
    latest = {}
    for mount in state.mounts:
        if mount.mapping != mapping_name:
            continue
        old = latest.get(mount.mountpoint)
        if old is None or mount.mounted_seq >= old.mounted_seq:
            latest[mount.mountpoint] = mount
    return latest


def _select_survivor(state, group, auth_fp, preferred_survivor, crypttab_names):
    names = [mapping.name for mapping in group]
    if preferred_survivor and preferred_survivor in names:
        return state.mappings[preferred_survivor]
    matching = [m for m in group if auth_fp and m.key_fp == auth_fp]
    pool = matching or list(group)
    for mapping in pool:
        if mapping.name in crypttab_names:
            return mapping
    # Prefer a mapping that currently carries the production mount, then the
    # most recently created one (the path that observed the rotated key).
    def score(mapping):
        return (len(_active_mounts(state, mapping.name)), mapping.created_seq)

    return sorted(pool, key=score, reverse=True)[0]


def build_recovery_plan(state, preferred_survivor=None, persistence=None):
    """Return an ordered list of :class:`RecoveryStep`."""
    persistence = persistence or {}
    crypttab_names = {
        str(entry.get("name")) for entry in persistence.get("crypttab", []) if entry.get("name")
    }
    fstab_by_mapping = {}
    for entry in persistence.get("fstab", []):
        device = str(entry.get("device", ""))
        name = device.replace("/dev/mapper/", "").strip("/")
        if name:
            fstab_by_mapping[name] = entry

    steps: List[RecoveryStep] = []
    counter = [0]

    def add(action, target, title, rationale, command=None, status="pending",
            event=None, **refs):
        counter[0] += 1
        steps.append(RecoveryStep(
            order=counter[0], action=action, target=str(target), title=title,
            command=command, rationale=rationale, status=status,
            event=event, refs=refs,
        ))
        return steps[-1]

    # Group active mappings by canonical backing device.
    groups: Dict[str, List[Any]] = {}
    device_by_key: Dict[str, Any] = {}
    for mapping in state.mappings.values():
        if not mapping.exists:
            continue
        device = state.devices.get(mapping.backing)
        key = device.id if device is not None else mapping.backing
        groups.setdefault(key, []).append(mapping)
        if device is not None:
            device_by_key[key] = device

    survivors: Dict[str, Any] = {}
    retirements = []  # (device_key, survivor_or_None, retired_mapping)

    for device_key in sorted(groups):
        group = sorted(groups[device_key], key=lambda m: m.created_seq)
        device = device_by_key.get(device_key)
        auth_fp, auth_source = authority_for(state, device)
        if len(group) >= 2:
            survivor = _select_survivor(
                state, group, auth_fp, preferred_survivor, crypttab_names
            )
            survivors[device_key] = survivor
            for mapping in group:
                if mapping.name != survivor.name:
                    retirements.append((device_key, survivor, mapping))
        else:
            mapping = group[0]
            stale = bool(auth_fp and mapping.key_fp != auth_fp)
            if stale:
                # Single mapping but cached key no longer matches the header.
                survivors[device_key] = None
                retirements.append((device_key, None, mapping))
            else:
                survivors[device_key] = mapping

    retired_names = {mapping.name for _, _, mapping in retirements}

    # ---- Phase 1: unmount holders of every retired mapping ----------------
    remount_candidates = []  # (survivor, mountpoint, fstype, options)
    for device_key, survivor, mapping in retirements:
        latest = _latest_mount_by_point(state, mapping.name)
        for mountpoint, mount in sorted(latest.items()):
            if mount.active:
                add(
                    action="umount", target=mountpoint,
                    title="卸载旧映射上的挂载 %s" % mountpoint,
                    rationale=(
                        "mapping %s 仍持有挂载 %s；必须先释放持有者，suspend/remove "
                        "才不会因 busy 失败。若忙，先用 lsof/fuser 定位并停止服务。"
                        % (mapping.name, mountpoint)
                    ),
                    command="umount %s" % mountpoint,
                    status="pending",
                    event={"type": "umount", "mountpoint": mountpoint,
                           "mapping": mapping.name},
                    mapping=mapping.name, mount_seq=mount.mounted_seq,
                )
            else:
                add(
                    action="umount", target=mountpoint,
                    title="旧映射挂载已晚卸载：%s" % mountpoint,
                    rationale=(
                        "事件流显示 %s 已于 seq=%s 卸载（晚卸载）；无需重复 umount，"
                        "但 mapping %s 仍缓存旧密钥，仍需挂起并移除。"
                        % (mountpoint, mount.unmounted_seq, mapping.name)
                    ),
                    command="umount %s  # 已完成" % mountpoint,
                    status="satisfied",
                    mapping=mapping.name, unmounted_seq=mount.unmounted_seq,
                )
            remount_candidates.append((survivor, mount))

    # ---- Phase 2: suspend retired mappings (with failure awareness) ------
    for device_key, survivor, mapping in retirements:
        last_attempt = mapping.suspend_attempts[-1] if mapping.suspend_attempts else None
        failed = last_attempt is not None and not last_attempt.ok
        if mapping.suspended:
            add(
                action="suspend", target=mapping.name,
                title="旧映射已处于 suspended：%s" % mapping.name,
                rationale="suspend 已成功，I/O 已冻结，可直接移除。",
                command="dmsetup suspend %s  # 已挂起" % mapping.name,
                status="satisfied",
                mapping=mapping.name,
            )
        elif failed:
            add(
                action="suspend", target=mapping.name,
                title="重试 suspend 旧映射（上次失败）：%s" % mapping.name,
                rationale=(
                    "seq=%s 的 suspend 失败（%s）；失败时该 mapping 仍有挂载/持有者。"
                    "上述 umount 步骤完成后重试；若仍失败，检查 dmsetup info 与"
                    " /proc/*/mounts 中的持有者，不要强制移除。"
                    % (last_attempt.seq, last_attempt.error or "unknown error")
                ),
                command="dmsetup suspend %s" % mapping.name,
                status="pending",
                event={"type": "suspend", "mapping": mapping.name, "ok": True,
                       "note": "recovery retry after umount"},
                mapping=mapping.name,
                last_failure={"seq": last_attempt.seq, "error": last_attempt.error},
            )
        else:
            add(
                action="suspend", target=mapping.name,
                title="挂起旧映射：%s" % mapping.name,
                rationale=(
                    "卸载完成后冻结 %s 的 I/O，确保移除期间没有新写入。" % mapping.name
                ),
                command="dmsetup suspend %s" % mapping.name,
                status="pending",
                event={"type": "suspend", "mapping": mapping.name, "ok": True},
                mapping=mapping.name,
            )

    # ---- Phase 3: remove retired mappings -------------------------------
    for device_key, survivor, mapping in retirements:
        if not mapping.exists:
            add(
                action="mapping.remove", target=mapping.name,
                title="旧映射已移除：%s" % mapping.name,
                rationale="mapping 已不存在，无需再执行 remove。",
                command="dmsetup remove %s  # 已移除" % mapping.name,
                status="satisfied", mapping=mapping.name,
                removed_seq=mapping.removed_seq,
            )
        else:
            add(
                action="mapping.remove", target=mapping.name,
                title="移除冲突旧映射：%s" % mapping.name,
                rationale=(
                    "该 mapping 的有效密钥指纹 %s 与 LUKS 头部权威 %s 不一致"
                    "（或与保留映射重复占用同一后端）；suspend 后移除，等价于 "
                    "cryptsetup close %s。"
                    % (mapping.key_fp,
                       authority_for(state, device_by_key.get(mapping.backing))[0],
                       mapping.name)
                ),
                command="dmsetup remove %s  # 或 cryptsetup close %s"
                       % (mapping.name, mapping.name),
                status="pending",
                event={"type": "mapping.remove", "mapping": mapping.name},
                mapping=mapping.name,
            )

    # ---- Phase 4: keyring cleanup ---------------------------------------
    kept_keyring_ids = {
        survivor.keyring_id
        for survivor in survivors.values()
        if survivor is not None and survivor.keyring_id
    }
    for device_key, survivor, mapping in retirements:
        if not mapping.keyring_id:
            continue
        entry = state.keyring.get(mapping.keyring_id)
        if entry is None:
            continue
        if entry.status == "removed":
            add(
                action="key.remove", target=entry.id,
                title="旧 keyring 条目已移除：%s" % entry.description,
                rationale=(
                    "条目于 seq=%s 被 key remove；旧 mapping 的 dm 表已缓存密钥，"
                    "移除 keyring 不会改变其有效密钥，这正是冲突能‘看起来有效’的原因。"
                    % entry.removed_seq
                ),
                command="keyctl unlink %s  # 已移除"
                        % (entry.serial or entry.description),
                status="satisfied", keyring=entry.id,
            )
        elif entry.id in kept_keyring_ids:
            add(
                action="key.remove", target=entry.id,
                title="保留 keyring 条目（仍被存活映射引用）：%s" % entry.description,
                rationale="该条目同时被保留映射 %s 引用，不能删除。"
                          % (survivor.name if survivor else "?"),
                command="# 保留 %s" % entry.description,
                status="satisfied", keyring=entry.id,
            )
        else:
            add(
                action="key.remove", target=entry.id,
                title="移除退役 keyring 条目：%s" % entry.description,
                rationale=(
                    "旧 mapping %s 即将删除，其引用的条目 %s（指纹 %s）已不属于当前"
                    " LUKS 主密钥，unlink 防止后续路径再次用旧密钥打开。"
                    % (mapping.name, entry.id, entry.key_fp)
                ),
                command="keyctl unlink %s" % (entry.serial or entry.description),
                status="pending",
                event={"type": "key.remove", "entry": entry.id},
                keyring=entry.id,
            )

    # ---- Phase 5: resume / create surviving mapping ----------------------
    seen_survivors = set()
    for device_key, survivor in sorted(survivors.items()):
        if survivor is None or survivor.name in seen_survivors:
            continue
        seen_survivors.add(survivor.name)
        if survivor.suspended:
            add(
                action="resume", target=survivor.name,
                title="恢复存活映射：%s" % survivor.name,
                rationale="存活映射当前处于 suspended，移除旧映射后需要 resume 恢复 I/O。",
                command="dmsetup resume %s" % survivor.name,
                status="pending",
                event={"type": "resume", "mapping": survivor.name},
                mapping=survivor.name,
            )

    # Single stale mapping with no current-key successor: recreate it.
    for device_key, survivor, mapping in retirements:
        if survivor is not None:
            continue
        device = device_by_key.get(device_key)
        auth_fp, _ = authority_for(state, device)
        current_entry = None
        if device is not None:
            currents = [
                entry for entry in state.keyring.values()
                if entry.status == "present" and entry.key_fp == auth_fp
            ]
            current_entry = currents[0] if currents else None
        recreate_event = {
            "type": "mapping.create", "name": mapping.name,
            "backing": mapping.backing, "cipher": mapping.cipher,
        }
        command = "cryptsetup open %s %s" % (
            device.id if device else mapping.backing, mapping.name)
        if current_entry is not None:
            recreate_event["keyring"] = current_entry.id
        elif auth_fp:
            recreate_event["key_fp"] = auth_fp
        add(
            action="mapping.create", target=mapping.name,
            title="用当前密钥重建唯一映射：%s" % mapping.name,
            rationale="旧映射密钥已过期且没有同设备的新映射；移除后必须用 LUKS 头部"
                      "当前密钥重新 open。",
            command=command, status="pending", event=recreate_event,
            mapping=mapping.name,
        )

    # ---- Phase 6: verify the survivor before restoring mounts ------------
    verified = set()
    for survivor in survivors.values():
        if survivor is None or survivor.name in verified:
            continue
        verified.add(survivor.name)
        device = state.devices.get(survivor.backing)
        add(
            action="verify", target=survivor.name,
            title="验证 %s 的密钥与唯一归属" % survivor.name,
            rationale=(
                "确认 dmsetup table 中有效密钥指纹等于 LUKS 头部 %s，且同一后端"
                "只有 %s 一份活动映射；检查挂载与文件系统可读性。"
                % (authority_for(state, device)[0], survivor.name)
            ),
            command=("dmsetup table %s; cryptsetup status %s; findmnt /dev/mapper/%s"
                     % (survivor.name, device.id if device else survivor.backing,
                        survivor.name)),
            status="manual", mapping=survivor.name,
        )

    # ---- Phase 7: migrate business mounts onto the survivor --------------
    for survivor, mount in remount_candidates:
        if survivor is None:
            continue
        already = any(
            m.active and m.mapping == survivor.name and m.mountpoint == mount.mountpoint
            for m in state.mounts
        )
        if already:
            continue
        fstab_hint = fstab_by_mapping.get(survivor.name)
        fstype = (fstab_hint or {}).get("fstype", mount.fstype)
        options = (fstab_hint or {}).get("options", mount.options)
        add(
            action="mount", target=mount.mountpoint,
            title="把业务挂载恢复到规范映射 %s：%s" % (survivor.name, mount.mountpoint),
            rationale=(
                "原挂载点 %s 属于退役映射 %s；冲突清除并验证密钥后，挂载到与 LUKS "
                "头部一致的存活映射 %s，避免业务继续访问错误密钥视图。"
                % (mount.mountpoint, mount.mapping, survivor.name)
            ),
            command="mount -t %s -o %s /dev/mapper/%s %s"
                    % (fstype, options or "defaults", survivor.name, mount.mountpoint),
            status="pending",
            event={"type": "mount", "mapping": survivor.name,
                   "mountpoint": mount.mountpoint, "fstype": fstype, "options": options},
            mapping=survivor.name, mountpoint=mount.mountpoint,
        )

    # ---- Phase 8: persistence hardening ----------------------------------
    add(
        action="persist", target="/etc/crypttab,/etc/fstab",
        title="固化配置并做重启验证",
        rationale=(
            "运行时映射与 keyring 条目在重启后消失；必须保证 /etc/crypttab 只为每个"
            " LUKS 设备保留一个规范 mapping 名和当前 keyring/keyfile，/etc/fstab "
            "指向该映射，然后重启并重新运行校验器，防止旧配置复现双映射。"
        ),
        command=("编辑 /etc/crypttab 与 /etc/fstab；systemctl daemon-reload；"
                 "reboot 后运行 python -m dmcrypt_validator reboot <scenario.json>"),
        status="manual",
    )

    return steps
