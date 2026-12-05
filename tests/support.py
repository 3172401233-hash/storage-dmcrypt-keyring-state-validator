"""Shared helpers and a parameterised race-scenario builder for tests."""

from __future__ import annotations
import json
import os

from dmcrypt_validator import replay
from dmcrypt_validator.keys import key_fp

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE_PATH = os.path.join(REPO_ROOT, "examples", "rotation_conflict.json")

RACE_UUID = "LUKS-TEST-UUID-0000-1111-2222-3333"
RACE_DEVICE = "/dev/sdb"
RACE_BY_UUID = "/dev/disk/by-uuid/" + RACE_UUID
RACE_BY_ID = "/dev/disk/by-id/virtio-race0001"


def load_example_scenario():
    with open(EXAMPLE_PATH, "r", encoding="utf-8") as handle:
        return json.load(handle)


def replay_example(at=None):
    scenario = load_example_scenario()
    return replay(scenario.get("events", []), up_to=at), scenario


def code_set(report):
    findings = report.findings if hasattr(report, "findings") else report["findings"]
    return {finding["code"] for finding in findings}


def findings_by_code(report, code):
    findings = report.findings if hasattr(report, "findings") else report["findings"]
    return [finding for finding in findings if finding["code"] == code]


def build_race_events(late_unmount=True, suspend_fail=True, overmount=False,
                      key_divergence=True, second_mount=True, same_mountpoint=False):
    """Build a compact two-path scenario.

    Returns ``(events, fingerprints)``.  When ``key_divergence`` is False the
    rotation is passphrase-only: the volume key stays identical and the two
    mappings are a same-key duplicate rather than a key divergence.
    """
    old_fp = key_fp("race-master-old")
    new_fp = key_fp("race-master-new")
    events = [
        {
            "type": "device.add", "id": RACE_DEVICE,
            "paths": [RACE_DEVICE, RACE_BY_UUID, RACE_BY_ID],
            "luks_uuid": RACE_UUID, "header_key_fp": old_fp,
            "cipher": "aes-xts-plain64",
        },
        {
            "type": "keyring.add", "id": "kr-old",
            "description": "luks:" + RACE_UUID, "serial": 2001,
            "key_fp": old_fp, "device": RACE_DEVICE, "luks_uuid": RACE_UUID,
        },
        {"type": "path", "action": "resolve", "path": RACE_BY_UUID,
         "target": RACE_DEVICE},
        {
            "type": "mapping.create", "name": "oldmap",
            "backing": RACE_BY_UUID, "keyring": "kr-old",
            "dm_uuid": "CRYPT-%s-oldmap" % RACE_UUID,
            "dev_major": 254, "dev_minor": 0,
        },
        {"type": "mount", "mapping": "oldmap",
         "mountpoint": "/mnt/data" if same_mountpoint else "/srv/data",
         "fstype": "ext4", "options": "rw,noatime"},
    ]

    if key_divergence:
        events.extend([
            {
                "type": "keyring.add", "id": "kr-new",
                "description": "luks:" + RACE_UUID, "serial": 2002,
                "key_fp": new_fp, "device": RACE_DEVICE, "luks_uuid": RACE_UUID,
            },
            {"type": "device.key-rotate", "device": RACE_DEVICE, "key_fp": new_fp},
            {"type": "key.remove", "entry": "kr-old"},
            {"type": "path", "action": "change", "path": RACE_BY_ID,
             "target": RACE_DEVICE},
            {
                "type": "mapping.create", "name": "newmap",
                "backing": RACE_BY_ID, "keyring": "kr-new",
                "dm_uuid": "CRYPT-%s-newmap" % RACE_UUID,
                "dev_major": 254, "dev_minor": 1,
            },
        ])
    else:
        events.extend([
            {"type": "keyring.passphrase-rotate", "entry": "kr-old",
             "passphrase": "new-passphrase-secret"},
            {"type": "path", "action": "change", "path": RACE_BY_UUID,
             "target": RACE_DEVICE},
            {
                "type": "mapping.create", "name": "newmap",
                "backing": RACE_BY_UUID, "keyring": "kr-old",
                "dm_uuid": "CRYPT-%s-newmap" % RACE_UUID,
                "dev_major": 254, "dev_minor": 1,
            },
        ])

    if second_mount:
        mountpoint = "/mnt/data" if (overmount or same_mountpoint) else "/mnt/race"
        events.append({"type": "mount", "mapping": "newmap",
                       "mountpoint": mountpoint, "fstype": "ext4", "options": "rw"})

    if suspend_fail:
        events.append({"type": "suspend", "mapping": "oldmap", "ok": False,
                       "error": "Device or resource busy"})

    if late_unmount:
        events.append({"type": "umount", "mountpoint": "/srv/data",
                       "mapping": "oldmap"})

    return events, {"old_fp": old_fp, "new_fp": new_fp}


def recovery_event_kinds(plan_events):
    return [evt.get("type") for evt in plan_events]
