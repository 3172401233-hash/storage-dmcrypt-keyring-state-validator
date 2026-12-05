"""Mount competition, late unmount, suspend failure and recovery replay."""

import json
import unittest

from dmcrypt_validator import analyze, apply_event, build_recovery_plan, replay
from dmcrypt_validator.model import (
    F_MOUNT_COMPETITION,
    F_MOUNT_SUSPENDED,
    F_MOUNTPOINT_OVERMOUNT,
    F_SUSPEND_FAILED,
)
from dmcrypt_validator.recovery import plan_to_events

from tests.support import build_race_events, code_set, findings_by_code


def assert_report_healthy(testcase, report):
    if not report.summary["healthy"]:
        testcase.fail("report still has critical/error findings:\n"
                      + json.dumps(report.findings, ensure_ascii=False, indent=2))


class MountRaceTests(unittest.TestCase):
    def test_competing_mounts_on_divergent_mappings_detected(self):
        events, _ = build_race_events(late_unmount=False, suspend_fail=False)
        report = analyze(replay(events))
        codes = code_set(report)
        self.assertIn(F_MOUNT_COMPETITION, codes)
        finding = findings_by_code(report, F_MOUNT_COMPETITION)[0]
        self.assertEqual(set(finding["refs"]["mappings"]), {"oldmap", "newmap"})
        self.assertEqual(set(finding["refs"]["mountpoints"]),
                         {"/srv/data", "/mnt/race"})

    def test_same_mountpoint_overmount_detected(self):
        events, _ = build_race_events(
            late_unmount=False, suspend_fail=False, same_mountpoint=True
        )
        report = analyze(replay(events))
        self.assertIn(F_MOUNTPOINT_OVERMOUNT, code_set(report))
        finding = findings_by_code(report, F_MOUNTPOINT_OVERMOUNT)[0]
        self.assertEqual(finding["refs"]["mountpoint"], "/mnt/data")
        self.assertEqual(set(finding["refs"]["mappings"]), {"oldmap", "newmap"})

    def test_mount_on_suspended_mapping_flagged(self):
        events = [
            {"type": "device.add", "id": "/dev/sdc",
             "paths": ["/dev/sdc", "/dev/disk/by-uuid/UUID-SUSP"]},
            {"type": "mapping.create", "name": "suspmap", "backing": "/dev/sdc",
             "key_fp": "aabbccddeeff0011"},
            {"type": "suspend", "mapping": "suspmap", "ok": True},
            {"type": "mount", "mapping": "suspmap", "mountpoint": "/mnt/susp",
             "fstype": "ext4"},
        ]
        report = analyze(replay(events))
        self.assertIn(F_MOUNT_SUSPENDED, code_set(report))

    def test_suspend_resume_roundtrip(self):
        events = [
            {"type": "device.add", "id": "/dev/sdc", "paths": ["/dev/sdc"]},
            {"type": "mapping.create", "name": "m1", "backing": "/dev/sdc",
             "key_fp": "aabbccddeeff0011"},
            {"type": "suspend", "mapping": "m1", "ok": True},
        ]
        state = replay(events)
        self.assertTrue(state.mappings["m1"].suspended)
        apply_event(state, {"type": "resume", "mapping": "m1"})
        self.assertFalse(state.mappings["m1"].suspended)
        report = analyze(state)
        self.assertNotIn(F_MOUNT_SUSPENDED, code_set(report))

    def test_failed_suspend_recorded_with_busy_holders(self):
        events, _ = build_race_events(late_unmount=False, suspend_fail=True)
        report = analyze(replay(events))
        self.assertIn(F_SUSPEND_FAILED, code_set(report))
        finding = findings_by_code(report, F_SUSPEND_FAILED)[0]
        self.assertEqual(finding["refs"]["error"], "Device or resource busy")
        self.assertEqual(finding["refs"]["active_mountpoints"], ["/srv/data"])

    def test_late_unmount_makes_umount_step_satisfied_and_preserves_conflict(self):
        events, _ = build_race_events(late_unmount=True, suspend_fail=True)
        state = replay(events)
        report = analyze(state)

        # Final state: the old mount is gone, so no live mount competition...
        self.assertNotIn(F_MOUNT_COMPETITION, code_set(report))
        # ...but the dual mapping / key divergence still stands.
        self.assertIn("ENC_KEY_DIVERGENCE", code_set(report))
        self.assertEqual(report.summary["mappings_active"], 2)

        plan = report.recovery
        umount_steps = [s for s in plan
                         if s["action"] == "umount" and s["target"] == "/srv/data"]
        self.assertEqual(len(umount_steps), 1)
        self.assertEqual(umount_steps[0]["status"], "satisfied")
        self.assertIn("晚卸载", umount_steps[0]["title"])

        positions = {step["action"]: index for index, step in enumerate(plan)}
        umount_idx = next(i for i, s in enumerate(plan)
                          if s["action"] == "umount" and s["target"] == "/srv/data")
        suspend_idx = next(i for i, s in enumerate(plan)
                           if s["action"] == "suspend" and s["target"] == "oldmap")
        remove_idx = next(i for i, s in enumerate(plan)
                          if s["action"] == "mapping.remove" and s["target"] == "oldmap")
        keyremove_idx = next(i for i, s in enumerate(plan)
                             if s["action"] == "key.remove" and s["target"] == "kr-old")
        self.assertLess(umount_idx, suspend_idx)
        self.assertLess(suspend_idx, remove_idx)
        self.assertLess(remove_idx, keyremove_idx)
        self.assertEqual([step["order"] for step in plan], list(range(1, len(plan) + 1)))

        suspend_step = plan[suspend_idx]
        self.assertEqual(suspend_step["status"], "pending")
        self.assertIn("上次失败", suspend_step["title"])
        self.assertIn("Device or resource busy", suspend_step["rationale"])

    def test_recovery_replay_with_late_unmount_clears_conflict(self):
        events, fingerprints = build_race_events(late_unmount=True, suspend_fail=True)
        state = replay(events)
        plan = build_recovery_plan(state)
        recovery_events = plan_to_events(plan)

        # Late umount already in the stream -> first replay action is the
        # retried successful suspend, then removal, then mount migration.
        self.assertEqual(
            [evt["type"] for evt in recovery_events],
            ["suspend", "mapping.remove", "mount"],
        )
        self.assertTrue(recovery_events[0]["ok"])

        fixed = replay(events + recovery_events)
        report = analyze(fixed)
        assert_report_healthy(self, report)
        self.assertFalse(fixed.mappings["oldmap"].exists)
        self.assertTrue(fixed.mappings["newmap"].exists)
        self.assertEqual(fixed.mappings["newmap"].key_fp, fingerprints["new_fp"])

        active_points = {m.mountpoint for m in fixed.mounts if m.active}
        self.assertEqual(active_points, {"/srv/data", "/mnt/race"})
        self.assertTrue(all(m.mapping == "newmap" for m in fixed.mounts if m.active))

    def test_recovery_replay_without_late_unmount_unmounts_first(self):
        events, fingerprints = build_race_events(late_unmount=False, suspend_fail=True)
        state = replay(events)
        report = analyze(state)
        self.assertIn(F_MOUNT_COMPETITION, code_set(report))

        plan = build_recovery_plan(state)
        recovery_events = plan_to_events(plan)
        self.assertEqual(recovery_events[0]["type"], "umount")
        self.assertEqual(recovery_events[0]["mountpoint"], "/srv/data")
        suspend_event = next(evt for evt in recovery_events if evt["type"] == "suspend")
        self.assertTrue(suspend_event["ok"])
        self.assertLess(
            recovery_events.index(recovery_events[0]),
            recovery_events.index(suspend_event),
        )

        fixed = replay(events + recovery_events)
        final_report = analyze(fixed)
        assert_report_healthy(self, final_report)
        self.assertFalse(fixed.mappings["oldmap"].exists)
        self.assertTrue(fixed.mappings["newmap"].exists)
        self.assertEqual(fixed.mappings["newmap"].key_fp, fingerprints["new_fp"])
        active = [m for m in fixed.mounts if m.active]
        self.assertTrue(all(m.mapping == "newmap" for m in active))
        self.assertEqual({m.mountpoint for m in active},
                         {"/srv/data", "/mnt/race"})

    def test_analysis_at_conflict_prefix_catches_competition_before_late_unmount(self):
        events, _ = build_race_events(late_unmount=True, suspend_fail=True)
        # The last event is the late umount; analyze just before it.
        prefix_state = replay(events, up_to=len(events) - 1)
        prefix_report = analyze(prefix_state)
        self.assertIn(F_MOUNT_COMPETITION, code_set(prefix_report))

        full_state = replay(events)
        full_report = analyze(full_state)
        self.assertNotIn(F_MOUNT_COMPETITION, code_set(full_report))


if __name__ == "__main__":
    unittest.main()
