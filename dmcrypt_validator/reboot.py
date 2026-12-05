"""Reboot simulation.

Runtime dm mappings, suspend state and keyring entries are kernel-volatile;
after a reboot only the backing block devices, the LUKS header and the
persistent configuration (``/etc/crypttab`` + ``/etc/fstab`` modelled as
:class:`PersistentConfig`) remain.  ``simulate_reboot`` replays the boot path
into a fresh :class:`SystemState`, which the analyzer can then verify.

This makes the reboot test deterministic: a corrected crypttab yields a single
current-key mapping, while a crypttab that still lists two open paths
(e.g. a stale keyfile) reproduces the conflict.
"""

from __future__ import annotations
from dataclasses import dataclass, field, fields
from typing import Any, Dict, List, Optional

from .engine import SystemState, apply_event, canonicalize_ref, find_keyring_entry
from .keys import fingerprint_material


@dataclass
class CrypttabEntry:
    name: str
    backing: str
    keyring: Optional[str] = None
    key_fp: Optional[str] = None
    key_material: Optional[str] = None
    options: str = "luks"


@dataclass
class FstabEntry:
    device: str
    mountpoint: str
    fstype: str = "ext4"
    options: str = "defaults"


@dataclass
class PersistentConfig:
    crypttab: List[CrypttabEntry] = field(default_factory=list)
    fstab: List[FstabEntry] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data):
        data = data or {}
        crypttab_fields = {f.name for f in fields(CrypttabEntry)}
        fstab_fields = {f.name for f in fields(FstabEntry)}
        crypttab = [
            CrypttabEntry(**{k: v for k, v in entry.items() if k in crypttab_fields})
            for entry in data.get("crypttab", [])
        ]
        fstab = [
            FstabEntry(**{k: v for k, v in entry.items() if k in fstab_fields})
            for entry in data.get("fstab", [])
        ]
        return cls(crypttab=crypttab, fstab=fstab)

    def to_dict(self):
        return {
            "crypttab": [entry.__dict__ for entry in self.crypttab],
            "fstab": [entry.__dict__ for entry in self.fstab],
        }


def _mapping_name_from_fstab_device(device):
    text = str(device)
    if text.startswith("/dev/mapper/"):
        return text[len("/dev/mapper/"):].strip("/")
    if text.startswith("/dev/"):
        return None
    if text.startswith("UUID="):
        return None
    return text.strip("/")


def simulate_reboot(old_state, config):
    """Return a fresh state representing the system after reboot + boot opens."""
    if isinstance(config, dict):
        config = PersistentConfig.from_dict(config)
    new_state = SystemState(scenario={"title": "reboot-simulation"})

    # 1. Backing block devices and LUKS headers persist.
    for device in old_state.devices.values():
        if device.removed:
            continue
        apply_event(new_state, {
            "type": "device.add",
            "id": device.id,
            "paths": list(device.paths),
            "luks_uuid": device.luks_uuid,
            "header_key_fp": device.header_key_fp,
            "cipher": device.cipher,
            "sector_size": device.sector_size,
            "header_version": device.header_version,
        })

    # 2. Boot unlock repopulates the keyring from crypttab key sources.
    reboot_keyring_id = {}
    for entry in config.crypttab:
        key_fp = entry.key_fp
        if key_fp is None and entry.key_material:
            key_fp = fingerprint_material(entry.key_material)
        description = entry.keyring or entry.name
        if key_fp is None and entry.keyring:
            old_entry = find_keyring_entry(old_state, entry.keyring)
            if old_entry is not None and old_entry.status == "present":
                key_fp = old_entry.key_fp
                description = old_entry.description
            else:
                new_state.diagnostics.append(
                    _diag(new_state, "REBOOT_KEYRING_MISSING",
                          "crypttab 条目 %s 引用的 keyring %s 在重启后无可解析密钥"
                          % (entry.name, entry.keyring))
                )
        keyring_id = "reboot-keyring:" + entry.name
        reboot_keyring_id[entry.name] = keyring_id
        if key_fp is not None:
            canonical_backing = canonicalize_ref(new_state, entry.backing)
            apply_event(new_state, {
                "type": "keyring.add",
                "id": keyring_id,
                "description": description,
                "key_fp": key_fp,
                "device": canonical_backing or entry.backing,
                "luks_uuid": (new_state.devices.get(canonical_backing).luks_uuid
                              if canonical_backing and canonical_backing in new_state.devices
                              else None),
                "serial": "reboot-%s" % entry.name,
            })

    # 3. crypttab drives mapping creation (one open per entry).
    for entry in config.crypttab:
        event = {
            "type": "mapping.create",
            "name": entry.name,
            "backing": entry.backing,
            "via_path": entry.backing,
            "cipher": "aes-xts-plain64",
            "note": "reboot: /etc/crypttab",
        }
        keyring_id = reboot_keyring_id.get(entry.name)
        if keyring_id is not None and keyring_id in new_state.keyring:
            event["keyring"] = keyring_id
        elif entry.key_fp:
            event["key_fp"] = entry.key_fp
        elif entry.key_material:
            event["key"] = entry.key_material
        apply_event(new_state, event)

    # 4. fstab drives mounts after mappings are up.
    for fstab_entry in config.fstab:
        mapping_name = _mapping_name_from_fstab_device(fstab_entry.device)
        if mapping_name is None:
            new_state.diagnostics.append(
                _diag(new_state, "REBOOT_FSTAB_DEVICE",
                      "fstab 设备 %s 无法对应到 crypttab mapping，跳过自动挂载"
                      % fstab_entry.device)
            )
            continue
        if mapping_name not in new_state.mappings:
            new_state.diagnostics.append(
                _diag(new_state, "REBOOT_FSTAB_MAPPING_MISSING",
                      "fstab 挂载 %s 指向的 mapping %s 未由 crypttab 创建"
                      % (fstab_entry.mountpoint, mapping_name))
            )
            continue
        apply_event(new_state, {
            "type": "mount",
            "mapping": mapping_name,
            "mountpoint": fstab_entry.mountpoint,
            "fstype": fstab_entry.fstype,
            "options": fstab_entry.options,
            "note": "reboot: /etc/fstab",
        })

    return new_state


def _diag(state, code, message):
    from .model import Diagnostic
    state.seq += 1
    return Diagnostic(seq=state.seq, code=code, message=message, kind="reboot")
