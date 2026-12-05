"""Reboot coverage: volatile runtime state vs persistent crypttab/fstab."""

import json
import unittest

from dmcrypt_validator import analyze, apply_event, build_recovery_plan, replay
from dmcrypt_validator.model import (
    F_CONFLICT_DUAL_MAPPING,
    F_KEY_DIVERGENCE,
    F_STALE_KEY,
)
from dmcrypt_validator.reboot import PersistentConfig, simulate_reboot
from dmcrypt_validator.recovery import plan_to_events
from dmcrypt_validator.scenarios import LUKS_UUID

from tests.support import code_set


def assert_healthy(testcase, report):
    if not report.summary["healthy"]:
        testcase.fail("unexpected findings after reboot/recovery:\n"
                      + json.dumps(report.findings, ensure_ascii=False, indent=2))


class RebootTests(unittest.TestCase):
    def setUp(self):
        self.scenario = build_scenario()
        self.state = replay(self.scenario["events"])
        self.ctx = self.scenario["key_context"]

    def test_correct_crypttab_reboots_to_single_healthy_mapping(self):
        config = PersistentConfig.from_dict(self.scenario["persistence"])
        rebooted = simulate_reboot(self.state, config)
        report = analyze(rebooted)

        self.assertEqual(report.summary["mappings_active"], 1)
        view = report.mapping_views[0]
        self.assertEqual(view["name"], "data")
        self.assertEqual(view["key_fp"], self.ctx["new_key_fp"])
        self.assertEqual(view["key_verdict"], "match")
        self.assertEqual(view["backing_canonical"], "/dev/vda")
        self.assertEqual(report.encryption[0]["status"], "OK")
        assert_healthy(self, report)

        active_mounts = {m.mountpoint: m.mapping
                         for m in rebooted.mounts if m.active}
        self.assertEqual(active_mounts, {"/srv/data": "data"})

    def test_stale_dual_crypttab_reproduces_conflict_after_reboot(self):
        bad_persistence = {
            "crypttab": [
                {
                    "name": "oldmap",
                    "backing": self.ctx["by_uuid_path"],
                    "key_fp": self.ctx["old_key_fp"],
                    "options": "luks",
                },
                {
                    "name": "data",
                    "backing": self.ctx["by_uuid_path"],
                    "keyring": "luks:" + LUKS_UUID,
                    "options": "luks",
                },
            ],
            "fstab": [],
        }
        config = PersistentConfig.from_dict(bad_persistence)
        rebooted = simulate_reboot(self.state, config)
        report = analyze(rebooted)
        codes = code_set(report)

        self.assertIn(F_CONFLICT_DUAL_MAPPING, codes)
        self.assertIn(F_KEY_DIVERGENCE, codes)
        self.assertIn(F_STALE_KEY, codes)
        self.assertEqual(report.conflicts[0]["kind"], "key-divergence")
        self.assertEqual(report.encryption[0]["status"], "DIVERGENT")

        views = {v["name"]: v for v in report.mapping_views}
        self.assertEqual(views["oldmap"]["key_fp"], self.ctx["old_key_fp"])
        self.assertEqual(views["oldmap"]["key_verdict"], "stale")
        self.assertEqual(views["data"]["key_fp"], self.ctx["new_key_fp"])
        self.assertEqual(views["data"]["key_verdict"], "match")

    def test_reboot_drops_volatile_runtime_mappings_and_keyring(self):
        config = PersistentConfig.from_dict(self.scenario["persistence"])
        rebooted = simulate_reboot(self.state, config)

        self.assertNotIn("oldmap", rebooted.mappings)
        self.assertNotIn("newmap", rebooted.mappings)
        self.assertNotIn("kr-old", rebooted.keyring)
        self.assertNotIn("kr-new", rebooted.keyring)
        # The pre-reboot state is not mutated by the simulation.
        self.assertIn("oldmap", self.state.mappings)
        self.assertIn("newmap", self.state.mappings)
        self.assertEqual(self.state.keyring["kr-old"].status, "removed")

    def test_recovery_plan_on_reboot_conflict_replays_to_clean_state(self):
        bad_persistence = {
            "crypttab": [
                {"name": "oldmap", "backing": self.ctx["by_uuid_path"],
                 "key_fp": self.ctx["old_key_fp"]},
                {"name": "data", "backing": self.ctx["by_uuid_path"],
                 "keyring": "luks:" + LUKS_UUID},
            ],
            "fstab": [],
        }
        rebooted = simulate_reboot(self.state, PersistentConfig.from_dict(bad_persistence))
        report = analyze(rebooted)
        self.assertFalse(report.summary["healthy"])

        plan = build_recovery_plan(rebooted)
        for event in plan_to_events(plan):
            apply_event(rebooted, event)

        fixed_report = analyze(rebooted)
        assert_healthy(self, fixed_report)
        self.assertFalse(rebooted.mappings["oldmap"].exists)
        self.assertTrue(rebooted.mappings["data"].exists)
        self.assertEqual(rebooted.mappings["data"].key_fp, self.ctx["new_key_fp"])

    def test_reboot_with_unknown_keyring_source_records_diagnostic(self):
        config = PersistentConfig.from_dict({
            "crypttab": [{"name": "data", "backing": self.ctx["by_uuid_path"],
                          "keyring": "luks:nonexistent-uuid"}],
            "fstab": [],
        })
        rebooted = simulate_reboot(self.state, config)
        self.assertTrue(any(d.code == "REBOOT_KEYRING_MISSING"
                            for d in rebooted.diagnostics))
        report = analyze(rebooted)
        self.assertIn("INPUT_DIAGNOSTIC", code_set(report))


def build_scenario():
    from dmcrypt_validator.scenarios import build_conflict_scenario
    return build_conflict_scenario()


if __name__ == "__main__":
    unittest.main()
