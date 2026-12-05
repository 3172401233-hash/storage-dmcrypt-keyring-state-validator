"""Built-in reproducible scenario: LUKS keyring rotation with dual mappings.

The event timeline exercises every input category requested in the task and
the two tricky edge cases (late unmount of the old mapping, failed suspend).
The same factory backs ``examples/rotation_conflict.json`` so the fixture and
the unit tests never drift.
"""

from __future__ import annotations
from typing import Any, Dict, List

from .keys import key_fp, key_material

LUKS_UUID = "LUKS-UUID-7f3a-9c2e-4b1d-a6e0-2c9f0d11aa77"
BACKING_DEVICE = "/dev/vda"
BY_UUID = "/dev/disk/by-uuid/" + LUKS_UUID
BY_ID = "/dev/disk/by-id/virtio-6f3a9c2e0d11"

OLD_KEY_LABEL = "master-key-before-rotation"
NEW_KEY_LABEL = "master-key-after-rotation"


def old_key_fp():
    return key_fp(OLD_KEY_LABEL)


def new_key_fp():
    return key_fp(NEW_KEY_LABEL)


def build_conflict_scenario():
    """Return the full scenario dict (events + persistence + key context)."""
    old_fp = old_key_fp()
    new_fp = new_key_fp()
    old_material = key_material(OLD_KEY_LABEL)
    new_material = key_material(NEW_KEY_LABEL)
    description = "luks:" + LUKS_UUID

    events: List[Dict[str, Any]] = [
        {
            "type": "device.add",
            "id": BACKING_DEVICE,
            "paths": [BACKING_DEVICE, BY_ID, BY_UUID],
            "luks_uuid": LUKS_UUID,
            "header_key_fp": old_fp,
            "cipher": "aes-xts-plain64",
            "sector_size": 512,
            "header_version": 2,
            "note": "LUKS 容器 /dev/vda，轮换前头部主密钥指纹为旧密钥",
        },
        {
            "type": "keyring.add",
            "id": "kr-old",
            "description": description,
            "serial": 1001,
            "key": old_material,
            "device": BACKING_DEVICE,
            "luks_uuid": LUKS_UUID,
            "note": "轮换前 keyring 条目，持有旧主密钥",
        },
        {
            "type": "path",
            "action": "resolve",
            "path": BY_UUID,
            "target": BACKING_DEVICE,
            "source": "udev",
            "note": "路径 A 侧：by-uuid 符号链接解析到 /dev/vda",
        },
        {
            "type": "mapping.create",
            "name": "oldmap",
            "backing": BY_UUID,
            "keyring": "kr-old",
            "dm_uuid": "CRYPT-%s-oldmap" % LUKS_UUID,
            "dev_major": 253,
            "dev_minor": 0,
            "via_path": BY_UUID,
            "note": "路径 A 在轮换前 open；dm 表缓存旧主密钥（快照）",
        },
        {
            "type": "mount",
            "mapping": "oldmap",
            "mountpoint": "/srv/data",
            "fstype": "ext4",
            "options": "rw,noatime",
            "source": "/dev/mapper/oldmap",
            "note": "旧映射上的生产挂载",
        },
        {
            "type": "keyring.add",
            "id": "kr-new",
            "description": description,
            "serial": 1002,
            "key": new_material,
            "device": BACKING_DEVICE,
            "luks_uuid": LUKS_UUID,
            "note": "轮换后写入新 keyring 条目，持有新主密钥",
        },
        {
            "type": "device.key-rotate",
            "device": BACKING_DEVICE,
            "key_fp": new_fp,
            "note": "LUKS 头部主密钥轮换提交，权威密钥变为新指纹",
        },
        {
            "type": "key.remove",
            "entry": "kr-old",
            "note": "旧 keyring 条目被 keyctl unlink；oldmap 已缓存密钥不受影响",
        },
        {
            "type": "path",
            "action": "change",
            "path": BY_ID,
            "target": BACKING_DEVICE,
            "source": "udev",
            "note": "路径 B 侧：by-id udev change 事件触发另一条打开路径",
        },
        {
            "type": "mapping.create",
            "name": "newmap",
            "backing": BY_ID,
            "keyring": "kr-new",
            "dm_uuid": "CRYPT-%s-newmap" % LUKS_UUID,
            "dev_major": 253,
            "dev_minor": 1,
            "via_path": BY_ID,
            "note": "路径 B 在轮换后用新 keyring 打开同一设备，缓存新主密钥",
        },
        {
            "type": "suspend",
            "mapping": "newmap",
            "ok": True,
            "note": "新映射维护性 suspend",
        },
        {
            "type": "resume",
            "mapping": "newmap",
            "note": "维护窗口结束 resume，新映射恢复 active",
        },
        {
            "type": "mount",
            "mapping": "newmap",
            "mountpoint": "/mnt/race",
            "fstype": "ext4",
            "options": "rw",
            "source": "/dev/mapper/newmap",
            "note": "竞争路径把新映射挂载到 /mnt/race，形成挂载竞争",
        },
        {
            "type": "suspend",
            "mapping": "oldmap",
            "ok": False,
            "error": "Device or resource busy",
            "note": "尝试 suspend 旧映射失败：/srv/data 仍挂载且有 I/O",
        },
        {
            "type": "umount",
            "mountpoint": "/srv/data",
            "mapping": "oldmap",
            "note": "管理员发现双映射后晚卸载旧映射挂载（mapping 本身仍在）",
        },
    ]

    return {
        "scenario": "luks-keyring-rotation-dual-mapping",
        "title": "LUKS keyring 轮换后双映射冲突",
        "target_python": "3.8.2",
        "description": (
            "旧 mapping oldmap 缓存轮换前主密钥并曾挂载 /srv/data；轮换后路径 B "
            "用新 keyring 打开同一 /dev/vda 得到 newmap 并挂载 /mnt/race。"
            "旧 mapping 的 suspend 因挂载 busy 失败，随后 /srv/data 被晚卸载。"
        ),
        "key_context": {
            "luks_uuid": LUKS_UUID,
            "backing_device": BACKING_DEVICE,
            "by_uuid_path": BY_UUID,
            "by_id_path": BY_ID,
            "old_key_label": OLD_KEY_LABEL,
            "new_key_label": NEW_KEY_LABEL,
            "old_key_fp": old_fp,
            "new_key_fp": new_fp,
        },
        "events": events,
        "persistence": {
            "crypttab": [
                {
                    "name": "data",
                    "backing": BY_UUID,
                    "keyring": description,
                    "options": "luks,discard",
                }
            ],
            "fstab": [
                {
                    "device": "/dev/mapper/data",
                    "mountpoint": "/srv/data",
                    "fstype": "ext4",
                    "options": "defaults,noatime",
                }
            ],
        },
    }


def write_example_json(path):
    import json
    scenario = build_conflict_scenario()
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(scenario, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    return path
