"""Event-driven state machine for dm-crypt verification inputs.

The input is an ordered event stream covering:
``device`` / ``keyring entry`` / ``mapping`` / ``suspend`` / ``resume`` /
``mount`` / ``umount`` (key remove) / ``path`` events.

Key semantics modelled here (the heart of the task):

* ``mapping.create`` snapshots the key fingerprint it resolves from the
  keyring entry or inline material into ``Mapping.key_fp``.  Later keyring
  replacement/removal never mutates that snapshot -- this is why the old
  mapping keeps working and still "looks valid".
* ``suspend`` events carry the observed command outcome (``ok``/``error``);
  a failed suspend is recorded on the mapping and leaves it active.
* path events and device aliases (``/dev/disk/by-uuid/...``,
  ``/dev/disk/by-id/...``) are canonicalised to the backing ``Device.id`` so
  block-device ownership is compared on the same identity.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from .keys import fingerprint_material
from .model import (
    Device,
    Diagnostic,
    KeyringEntry,
    Mapping,
    Mount,
    PathObservation,
    SuspendAttempt,
)


class EventError(Exception):
    """Raised when an event references missing/inconsistent state."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _norm(value):
    return str(value if value is not None else "").strip().lower().replace("_", "-")


def normalize_kind(evt):
    """Map the many accepted event vocabularies to a canonical kind."""
    raw = _norm(evt.get("type") or evt.get("event") or evt.get("kind"))
    action = _norm(evt.get("action"))

    direct = {
        "suspend": "suspend",
        "dmsetup-suspend": "suspend",
        "resume": "resume",
        "dmsetup-resume": "resume",
        "mount": "mount",
        "mount-add": "mount",
        "umount": "umount",
        "unmount": "umount",
        "path": "path",
        "path-event": "path",
        "udev": "path",
        "key-remove": "keyring.remove",
        "key-remove-entry": "keyring.remove",
        "key-delete": "keyring.remove",
        "key-add": "keyring.add",
        "key-replace": "keyring.replace",
        "key-rotate": "keyring.replace",
        "keyring-remove": "keyring.remove",
        "keyring-add": "keyring.add",
        "keyring-replace": "keyring.replace",
        "keyring-rotate": "keyring.replace",
        "mapping-create": "mapping.create",
        "mapping-add": "mapping.create",
        "mapping-open": "mapping.create",
        "mapping-remove": "mapping.remove",
        "mapping-delete": "mapping.remove",
        "mapping-close": "mapping.remove",
    }
    if raw in direct:
        kind = direct[raw]
        if kind == "mount" and action in ("remove", "delete", "umount", "unmount"):
            return "umount"
        return kind

    if "." in raw:
        domain, _, act = raw.partition(".")
        domain = {
            "dm": "mapping",
            "dmsetup": "dm",
            "cryptsetup": "mapping",
            "keyctl": "keyring",
            "luks": "device",
        }.get(domain, domain)
        dotted = {
            ("device", "add"): "device.add",
            ("device", "update"): "device.add",
            ("device", "create"): "device.add",
            ("device", "remove"): "device.remove",
            ("device", "delete"): "device.remove",
            ("device", "key-rotate"): "device.key-rotate",
            ("device", "rotate-key"): "device.key-rotate",
            ("device", "rotate"): "device.key-rotate",
            ("device", "header"): "device.key-rotate",
            ("luks", "rotate"): "device.key-rotate",
            ("luks", "key-rotate"): "device.key-rotate",
            ("luks", "change-key"): "device.key-rotate",
            ("keyring", "add"): "keyring.add",
            ("keyring", "replace"): "keyring.replace",
            ("keyring", "rotate"): "keyring.replace",
            ("keyring", "update"): "keyring.replace",
            ("keyring", "remove"): "keyring.remove",
            ("keyring", "delete"): "keyring.remove",
            ("keyring", "unlink"): "keyring.remove",
            ("keyring", "passphrase-rotate"): "keyring.passphrase-rotate",
            ("keyring", "passphrase-change"): "keyring.passphrase-rotate",
            ("key", "add"): "keyring.add",
            ("key", "replace"): "keyring.replace",
            ("key", "rotate"): "keyring.replace",
            ("key", "remove"): "keyring.remove",
            ("key", "unlink"): "keyring.remove",
            ("mapping", "create"): "mapping.create",
            ("mapping", "add"): "mapping.create",
            ("mapping", "open"): "mapping.create",
            ("mapping", "remove"): "mapping.remove",
            ("mapping", "delete"): "mapping.remove",
            ("mapping", "close"): "mapping.remove",
            ("dm", "suspend"): "suspend",
            ("dm", "resume"): "resume",
            ("dmsetup", "suspend"): "suspend",
            ("dmsetup", "resume"): "resume",
            ("mount", "add"): "mount",
            ("mount", "mount"): "mount",
            ("mount", "remove"): "umount",
            ("mount", "umount"): "umount",
            ("mount", "unmount"): "umount",
            ("path", "event"): "path",
            ("path", "add"): "path",
            ("path", "resolve"): "path",
            ("path", "change"): "path",
            ("udev", "event"): "path",
        }
        key = (domain, act)
        if key in dotted:
            return dotted[key]
        raise EventError("UNKNOWN_EVENT_TYPE", "无法识别的事件类型: %r" % raw)

    bare_domains = {
        "device": "device",
        "keyring": "keyring",
        "key": "keyring",
        "mapping": "mapping",
        "dm": "mapping",
        "mount": "mount",
        "path": "path",
    }
    if raw in bare_domains:
        domain = bare_domains[raw]
        if domain == "device":
            if action in ("key-rotate", "rotate-key", "header", "rotate"):
                return "device.key-rotate"
            if action in ("remove", "delete"):
                return "device.remove"
            return "device.add"
        if domain == "keyring":
            if action in ("remove", "delete", "unlink"):
                return "keyring.remove"
            if action in ("replace", "rotate", "update"):
                return "keyring.replace"
            if action in ("passphrase-rotate", "passphrase-change"):
                return "keyring.passphrase-rotate"
            return "keyring.add"
        if domain == "mapping":
            if action in ("remove", "delete", "close"):
                return "mapping.remove"
            return "mapping.create"
        if domain == "mount":
            if action in ("remove", "delete", "umount", "unmount"):
                return "umount"
            return "mount"
        return "path"

    raise EventError("UNKNOWN_EVENT_TYPE", "无法识别的事件类型: %r" % raw)


class SystemState:
    """Mutable replay state; one instance per verification run."""

    def __init__(self, scenario=None):
        self.seq = 0
        self.scenario = scenario or {}
        self.devices: Dict[str, Device] = {}
        self.path_index: Dict[str, str] = {}
        self.keyring: Dict[str, KeyringEntry] = {}
        self.mappings: Dict[str, Mapping] = {}
        self.mounts: List[Mount] = []
        self.path_events: List[PathObservation] = []
        self.records: List[Dict[str, Any]] = []
        self.diagnostics: List[Diagnostic] = []

    def next_seq(self):
        self.seq += 1
        return self.seq


def canonicalize_ref(state, ref):
    """Resolve a device/path reference to a canonical Device.id."""
    if ref is None:
        return None
    ref = str(ref)
    dev = state.devices.get(ref)
    if dev is not None and not dev.removed:
        return dev.id
    mapped = state.path_index.get(ref)
    if mapped is not None and mapped in state.devices:
        return mapped
    for device in state.devices.values():
        if ref == device.id or ref in device.paths:
            return device.id
    return None


def find_keyring_entry(state, ref):
    """Find a keyring entry by id, description or serial; prefer present/latest."""
    if ref is None:
        return None
    ref = str(ref)
    if ref in state.keyring:
        return state.keyring[ref]
    matches = [
        entry
        for entry in state.keyring.values()
        if entry.description == ref or str(entry.serial) == ref or entry.id == ref
    ]
    if not matches:
        return None
    present = [entry for entry in matches if entry.status == "present"]
    pool = present or matches
    return sorted(pool, key=lambda entry: entry.updated_seq)[-1]


def entry_bound_to_device(entry, device):
    if entry.device and entry.device == device.id:
        return True
    if entry.luks_uuid and device.luks_uuid and entry.luks_uuid == device.luks_uuid:
        return True
    if device.luks_uuid and device.luks_uuid in (entry.description or ""):
        return True
    return False


def authority_for(state, device):
    """Return (authority_key_fp, source) for a backing device."""
    if device is None:
        return None, "unknown"
    if device.header_key_fp:
        return device.header_key_fp, "luks-header"
    currents = [
        entry
        for entry in state.keyring.values()
        if entry.status == "present" and entry.key_fp and entry_bound_to_device(entry, device)
    ]
    if len(currents) == 1:
        return currents[0].key_fp, "keyring"
    if len(currents) > 1:
        return None, "ambiguous-keyring"
    return None, "unknown"


def _register_path(state, path, device_id):
    if not path:
        return
    path = str(path)
    state.path_index[path] = device_id
    device = state.devices.get(device_id)
    if device is not None and path not in device.paths:
        device.paths.append(path)


def _resolve_key_fp(evt):
    """Resolve explicit key material/fingerprint from an event."""
    key_material = evt.get("key") or evt.get("key_material")
    key_fp = evt.get("key_fp") or evt.get("fingerprint")
    if key_fp:
        return str(key_fp), key_material
    if key_material:
        return fingerprint_material(key_material), key_material
    return None, key_material


# ---------------------------------------------------------------------------
# Event handlers
# ---------------------------------------------------------------------------

def _handle_device_add(state, evt, seq):
    dev_id = str(evt.get("id") or evt.get("device") or evt.get("name"))
    if not dev_id:
        raise EventError("DEVICE_ID_MISSING", "device 事件缺少 id/device")
    raw_paths = evt.get("paths")
    if raw_paths is None:
        raw_paths = [evt["path"]] if evt.get("path") else [dev_id]
    paths = [str(p) for p in raw_paths]
    luks = evt.get("luks") or {}
    luks_uuid = evt.get("luks_uuid") or luks.get("uuid")
    header_fp = evt.get("header_key_fp") or luks.get("header_key_fp")
    device = state.devices.get(dev_id)
    if device is None:
        device = Device(
            id=dev_id,
            paths=[],
            luks_uuid=luks_uuid,
            header_key_fp=header_fp,
            cipher=evt.get("cipher", "aes-xts-plain64"),
            sector_size=int(evt.get("sector_size", 512)),
            header_version=int(evt.get("header_version", 2)),
            added_seq=seq,
        )
        state.devices[dev_id] = device
    merged = list(device.paths)
    for path in paths:
        if path not in merged:
            merged.append(path)
    device.paths = merged
    if luks_uuid:
        device.luks_uuid = luks_uuid
    if header_fp:
        if device.header_key_fp and device.header_key_fp != header_fp:
            device.key_rotations.append(
                {"seq": seq, "old_key_fp": device.header_key_fp, "new_key_fp": header_fp}
            )
        device.header_key_fp = header_fp
    if evt.get("cipher"):
        device.cipher = str(evt["cipher"])
    if evt.get("sector_size") is not None:
        device.sector_size = int(evt["sector_size"])
    device.removed = False
    for path in device.paths:
        _register_path(state, path, dev_id)
    return {"device": dev_id, "paths": list(device.paths)}


def _handle_device_remove(state, evt, seq):
    ref = str(evt.get("id") or evt.get("device") or evt.get("name"))
    canonical = canonicalize_ref(state, ref) or ref
    device = state.devices.get(canonical)
    if device is None:
        raise EventError("DEVICE_NOT_FOUND", "device 不存在: %s" % ref)
    device.removed = True
    return {"device": device.id}


def _handle_device_key_rotate(state, evt, seq):
    ref = str(evt.get("device") or evt.get("id") or evt.get("backing") or evt.get("name"))
    canonical = canonicalize_ref(state, ref)
    device = state.devices.get(canonical or ref)
    if device is None:
        raise EventError("DEVICE_NOT_FOUND", "key-rotate 目标 device 不存在: %s" % ref)
    key_fp = evt.get("key_fp")
    if not key_fp and evt.get("key"):
        key_fp = fingerprint_material(evt["key"])
    if not key_fp:
        raise EventError("KEY_FP_MISSING", "device.key-rotate 缺少 key_fp/key")
    old = device.header_key_fp
    device.header_key_fp = str(key_fp)
    device.key_rotations.append(
        {"seq": seq, "old_key_fp": old, "new_key_fp": str(key_fp),
         "note": evt.get("note")}
    )
    return {"device": device.id, "old_key_fp": old, "new_key_fp": str(key_fp)}


def _keyring_entry_id(evt, description):
    return str(evt.get("id") or evt.get("entry") or evt.get("keyring")
               or ("keyring:" + description if description else "keyring:unnamed"))


def _handle_keyring_add(state, evt, seq):
    description = str(evt.get("description") or evt.get("name") or evt.get("id")
                      or evt.get("entry") or "unnamed")
    entry_id = _keyring_entry_id(evt, description)
    key_fp, key_material = _resolve_key_fp(evt)
    luks = evt.get("luks") or {}
    entry = state.keyring.get(entry_id)
    if entry is None:
        entry = KeyringEntry(
            id=entry_id,
            description=description,
            key_fp=key_fp,
            key_material=key_material,
            serial=evt.get("serial"),
            status="present",
            device=evt.get("device") or evt.get("backing"),
            luks_uuid=evt.get("luks_uuid") or luks.get("uuid"),
            added_seq=seq,
            updated_seq=seq,
        )
        state.keyring[entry_id] = entry
    else:
        entry.description = description
        if key_fp:
            entry.history.append(
                {"seq": seq, "old_key_fp": entry.key_fp, "new_key_fp": key_fp, "action": "replace"}
            )
            entry.key_fp = key_fp
        if key_material:
            entry.key_material = key_material
        if evt.get("serial") is not None:
            entry.serial = evt.get("serial")
        if evt.get("device") or evt.get("backing"):
            entry.device = evt.get("device") or evt.get("backing")
        if evt.get("luks_uuid") or luks.get("uuid"):
            entry.luks_uuid = evt.get("luks_uuid") or luks.get("uuid")
        entry.status = "present"
        entry.removed_seq = None
        entry.updated_seq = seq
    if evt.get("passphrase"):
        entry.passphrase_fp = fingerprint_material(evt["passphrase"])
    elif evt.get("passphrase_fp"):
        entry.passphrase_fp = str(evt["passphrase_fp"])
    # An add/replace may also commit the rotated header key.
    header_fp = evt.get("header_key_fp")
    if header_fp and (entry.device or entry.luks_uuid):
        target_ref = entry.device or entry.luks_uuid
        canonical = canonicalize_ref(state, target_ref)
        device = state.devices.get(canonical or target_ref)
        if device is not None:
            old = device.header_key_fp
            device.header_key_fp = str(header_fp)
            if old != header_fp:
                device.key_rotations.append(
                    {"seq": seq, "old_key_fp": old, "new_key_fp": str(header_fp),
                     "note": evt.get("note")}
                )
    return {"keyring": entry_id, "key_fp": entry.key_fp, "status": entry.status}


def _handle_keyring_replace(state, evt, seq):
    return _handle_keyring_add(state, evt, seq)


def _handle_keyring_remove(state, evt, seq):
    ref = evt.get("entry") or evt.get("id") or evt.get("keyring") or evt.get("description")
    entry = find_keyring_entry(state, ref) if ref is not None else None
    if entry is None and evt.get("description"):
        entry = find_keyring_entry(state, evt["description"])
    if entry is None:
        raise EventError("KEYRING_ENTRY_NOT_FOUND", "keyring 条目不存在: %s" % ref)
    entry.status = "removed"
    entry.removed_seq = seq
    entry.updated_seq = seq
    entry.history.append({"seq": seq, "action": "remove"})
    return {"keyring": entry.id, "status": "removed"}


def _handle_keyring_passphrase_rotate(state, evt, seq):
    ref = evt.get("entry") or evt.get("id") or evt.get("keyring") or evt.get("description")
    entry = find_keyring_entry(state, ref) if ref is not None else None
    if entry is None:
        raise EventError("KEYRING_ENTRY_NOT_FOUND", "passphrase 轮换目标条目不存在: %s" % ref)
    old = entry.passphrase_fp
    if evt.get("passphrase_fp"):
        entry.passphrase_fp = str(evt["passphrase_fp"])
    elif evt.get("passphrase"):
        entry.passphrase_fp = fingerprint_material(evt["passphrase"])
    else:
        raise EventError("PASSPHRASE_MISSING", "passphrase-rotate 缺少 passphrase/passphrase_fp")
    entry.updated_seq = seq
    entry.history.append(
        {"seq": seq, "action": "passphrase-rotate", "old_passphrase_fp": old,
         "new_passphrase_fp": entry.passphrase_fp}
    )
    # NOTE: the volume key (Mapping.key_fp source) is intentionally untouched:
    # rotating a LUKS key-slot passphrase does not rotate the master key.
    return {"keyring": entry.id, "passphrase_fp": entry.passphrase_fp}


def _resolve_mapping_key(state, evt):
    explicit_fp, material = _resolve_key_fp(evt)
    if explicit_fp is not None:
        return explicit_fp, "inline", None
    kr_ref = evt.get("keyring") or evt.get("keyring_entry") or evt.get("key_entry")
    if kr_ref is not None:
        entry = find_keyring_entry(state, kr_ref)
        if entry is None:
            raise EventError("KEYRING_ENTRY_NOT_FOUND", "mapping 引用的 keyring 条目不存在: %s" % kr_ref)
        return entry.key_fp, "keyring:" + entry.id, entry.id
    return None, "inline", None


def _handle_mapping_create(state, evt, seq):
    name = str(evt.get("name") or evt.get("mapping") or evt.get("mapping_name"))
    if not name or name == "None":
        raise EventError("MAPPING_NAME_MISSING", "mapping.create 缺少 name")
    existing = state.mappings.get(name)
    if existing is not None and existing.exists:
        raise EventError("MAPPING_EXISTS", "mapping 已存在且有效: %s" % name)

    backing_ref = evt.get("backing") or evt.get("device") or evt.get("dev") or evt.get("underlying")
    canonical = canonicalize_ref(state, backing_ref) if backing_ref else None
    if backing_ref and canonical is None:
        state.diagnostics.append(
            Diagnostic(seq=seq, code="BACKING_UNRESOLVED",
                       message="mapping %s 的后端设备无法规范化: %s" % (name, backing_ref),
                       kind="mapping.create")
        )
    backing = canonical or str(backing_ref)
    key_fp, key_source, keyring_id = _resolve_mapping_key(state, evt)
    if key_fp is None:
        state.diagnostics.append(
            Diagnostic(seq=seq, code="KEY_UNRESOLVED",
                       message="mapping %s 无法解析有效密钥" % name, kind="mapping.create")
        )

    device = state.devices.get(canonical) if canonical else None
    luks_uuid = device.luks_uuid if device else evt.get("luks_uuid")
    devnode = str(evt.get("devnode") or ("/dev/mapper/" + name))
    dm_uuid = evt.get("dm_uuid") or (("CRYPT-%s-%s" % (luks_uuid, name)) if luks_uuid else None)
    via_path = evt.get("via_path") or evt.get("path")
    if via_path and canonical:
        _register_path(state, str(via_path), canonical)

    mapping = Mapping(
        name=name,
        devnode=devnode,
        backing=backing,
        key_fp=key_fp,
        key_source=key_source,
        created_seq=seq,
        dm_uuid=dm_uuid,
        dev_major=evt.get("dev_major"),
        dev_minor=evt.get("dev_minor"),
        cipher=str(evt.get("cipher", "aes-xts-plain64")),
        sector_size=int(evt.get("sector_size", 512)),
        keyring_id=keyring_id,
        via_path=str(via_path) if via_path else None,
        suspended=bool(evt.get("suspended", False)),
        exists=True,
    )
    state.mappings[name] = mapping
    return {"mapping": name, "backing": backing, "key_fp": key_fp,
            "key_source": key_source, "suspended": mapping.suspended}


def _handle_mapping_remove(state, evt, seq):
    name = str(evt.get("name") or evt.get("mapping") or evt.get("mapping_name"))
    mapping = state.mappings.get(name)
    if mapping is None:
        raise EventError("MAPPING_NOT_FOUND", "mapping 不存在: %s" % name)
    active_mounts = [mount for mount in state.mounts if mount.active and mount.mapping == name]
    if active_mounts:
        state.diagnostics.append(
            Diagnostic(seq=seq, code="MAPPING_REMOVED_WITH_HOLDERS",
                       message="mapping %s 仍有活动挂载 %s 时被移除"
                               % (name, [m.mountpoint for m in active_mounts]),
                       kind="mapping.remove")
        )
    mapping.exists = False
    mapping.suspended = False
    mapping.removed_seq = seq
    return {"mapping": name, "removed": True,
            "active_mounts": [m.mountpoint for m in active_mounts]}


def _get_mapping(state, name):
    mapping = state.mappings.get(str(name))
    if mapping is None:
        raise EventError("MAPPING_NOT_FOUND", "mapping 不存在: %s" % name)
    return mapping


def _handle_suspend(state, evt, seq):
    name = evt.get("mapping") or evt.get("name")
    mapping = _get_mapping(state, name)
    ok = bool(evt.get("ok", True))
    error = evt.get("error") or evt.get("message")
    attempt = SuspendAttempt(
        seq=seq, mapping=mapping.name, ok=ok,
        error=str(error) if error else None, note=evt.get("note"),
    )
    mapping.suspend_attempts.append(attempt)
    if ok:
        mapping.suspended = True
        mapping.last_suspend_seq = seq
    return {"mapping": mapping.name, "suspended": mapping.suspended, "ok": ok,
            "error": attempt.error}


def _handle_resume(state, evt, seq):
    name = evt.get("mapping") or evt.get("name")
    mapping = _get_mapping(state, name)
    mapping.suspended = False
    mapping.last_resume_seq = seq
    return {"mapping": mapping.name, "suspended": False}


def _handle_mount(state, evt, seq):
    name = str(evt.get("mapping") or evt.get("name") or evt.get("mapper"))
    mapping = state.mappings.get(name)
    if mapping is None:
        raise EventError("MAPPING_NOT_FOUND", "mount 目标 mapping 不存在: %s" % name)
    mountpoint = str(evt.get("mountpoint") or evt.get("path") or evt.get("mount"))
    if not mountpoint or mountpoint == "None":
        raise EventError("MOUNTPOINT_MISSING", "mount 事件缺少 mountpoint")
    ok = bool(evt.get("ok", True))
    mount = Mount(
        mountpoint=mountpoint,
        mapping=name,
        fstype=str(evt.get("fstype", "unknown")),
        options=str(evt.get("options", "")),
        active=ok,
        mounted_seq=seq,
        source=evt.get("source") or mapping.devnode,
        error=(str(evt.get("error")) if not ok and evt.get("error") else None),
    )
    state.mounts.append(mount)
    if not ok:
        state.diagnostics.append(
            Diagnostic(seq=seq, code="MOUNT_FAILED",
                       message="挂载 %s -> %s 失败: %s" % (name, mountpoint, mount.error),
                       kind="mount")
        )
    return {"mountpoint": mountpoint, "mapping": name, "active": mount.active}


def _handle_umount(state, evt, seq):
    mountpoint = evt.get("mountpoint") or evt.get("path") or evt.get("mount")
    mapping_ref = evt.get("mapping") or evt.get("name")
    if mountpoint is None and mapping_ref is None:
        raise EventError("UMOUNT_TARGET_MISSING", "umount 事件缺少 mountpoint/mapping")
    targets = [
        mount for mount in state.mounts
        if mount.active
        and (mountpoint is None or mount.mountpoint == str(mountpoint))
        and (mapping_ref is None or mount.mapping == str(mapping_ref))
    ]
    if not targets:
        raise EventError("MOUNT_NOT_FOUND",
                         "没有活动挂载可卸载: mp=%s mapping=%s" % (mountpoint, mapping_ref))
    for mount in targets:
        mount.active = False
        mount.unmounted_seq = seq
    return {"umounted": [m.mountpoint for m in targets]}


def _handle_path(state, evt, seq):
    path = str(evt.get("path") or evt.get("name") or "")
    if not path:
        raise EventError("PATH_MISSING", "path 事件缺少 path")
    action = _norm(evt.get("action") or evt.get("event") or "event")
    target = evt.get("target") or evt.get("device")
    mapping_ref = evt.get("mapping")
    canonical = canonicalize_ref(state, target) if target else None
    resolved = canonical is not None
    if action in ("remove", "delete", "udev-remove"):
        state.path_index.pop(path, None)
    elif canonical:
        _register_path(state, path, canonical)
    observation = PathObservation(
        seq=seq, path=path, action=action,
        target=str(target) if target else None,
        canonical=canonical, resolved=resolved,
        mapping=str(mapping_ref) if mapping_ref else None,
        note=evt.get("note"),
    )
    state.path_events.append(observation)
    if target and not resolved:
        state.diagnostics.append(
            Diagnostic(seq=seq, code="PATH_UNRESOLVED",
                       message="路径事件 %s -> %s 无法解析到已注册设备" % (path, target),
                       kind="path")
        )
    return {"path": path, "action": action, "canonical": canonical, "resolved": resolved}


HANDLERS = {
    "device.add": _handle_device_add,
    "device.update": _handle_device_add,
    "device.remove": _handle_device_remove,
    "device.key-rotate": _handle_device_key_rotate,
    "keyring.add": _handle_keyring_add,
    "keyring.replace": _handle_keyring_replace,
    "keyring.remove": _handle_keyring_remove,
    "keyring.passphrase-rotate": _handle_keyring_passphrase_rotate,
    "mapping.create": _handle_mapping_create,
    "mapping.remove": _handle_mapping_remove,
    "suspend": _handle_suspend,
    "resume": _handle_resume,
    "mount": _handle_mount,
    "umount": _handle_umount,
    "path": _handle_path,
}


def apply_event(state, evt):
    """Apply one event dict to ``state``; returns the record dict."""
    seq = state.next_seq()
    try:
        kind = normalize_kind(evt)
    except EventError as exc:
        state.diagnostics.append(Diagnostic(seq=seq, code=exc.code, message=exc.message,
                                            kind="normalize"))
        record = {"seq": seq, "kind": None, "ok": False, "error": exc.message,
                  "event": evt}
        state.records.append(record)
        return record
    handler = HANDLERS[kind]
    try:
        result = handler(state, evt, seq) or {}
    except EventError as exc:
        state.diagnostics.append(Diagnostic(seq=seq, code=exc.code, message=exc.message,
                                            kind=kind))
        record = {"seq": seq, "kind": kind, "ok": False, "error": exc.message,
                  "event": evt}
        state.records.append(record)
        return record
    record = {"seq": seq, "kind": kind, "ok": True, "event": evt, **result}
    state.records.append(record)
    return record


def replay(events, state=None, up_to=None):
    """Replay an ordered event list; ``up_to`` limits to the first N events."""
    if state is None:
        state = SystemState()
    for index, evt in enumerate(events or []):
        if up_to is not None and index >= up_to:
            break
        apply_event(state, evt)
    return state


def replay_scenario(scenario):
    """Build state from a scenario dict (``events`` plus optional seeds)."""
    state = SystemState(scenario=scenario)
    seeds = []
    for device in scenario.get("devices", []) or []:
        seeds.append({"type": "device.add", **device})
    for entry in scenario.get("keyring", []) or []:
        seeds.append({"type": "keyring.add", **entry})
    replay(seeds + list(scenario.get("events", [])), state=state)
    return state


def load_scenario(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def default_example_path():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), "examples", "rotation_conflict.json")
