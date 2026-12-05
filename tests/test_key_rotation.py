"""Key rotation coverage: cached effective keys, divergence detection,
key removal semantics and passphrase-only rotation (master key unchanged)."""

import unittest

from dmcrypt_validator import analyze, replay
from dmcrypt_validator.keys import key_fp
from dmcrypt_validator.model import (
    F_CONFLICT_DUAL_MAPPING,
    F_KEY_DIVERGENCE,
    F_KEYRING_REMOVED,
    F_SUSPEND_FAILED,
    F_STALE_KEY,
)
from dmcrypt_validator.scenarios import build_conflict_scenario

from tests.support import code_set, build_race_events, load_example_scenario


class KeyRotationTests(unittest.TestCase):
    def setUp(self):
        self.scenario = build_conflict_scenario()
        self.state = replay(self.scenario["events"])
        self.report = analyze(self.state, persistence=self.scenario.get("persistence"))
        self.ctx = self.scenario["key_context"]

    def test_fingerprints_are_stable_distinct_hex(self):
        import re
        self.assertRegex(self.ctx["old_key_fp"], r"^[0-9a-f]{16}$")
        self.assertRegex(self.ctx["new_key_fp"], r"^[0-9a-f]{16}$")
        self.assertNotEqual(self.ctx["old_key_fp"], self.ctx["new_key_fp"])
        self.assertEqual(key_fp("master-key-before-rotation"), self.ctx["old_key_fp"])
        self.assertEqual(key_fp("master-key-after-rotation"), self.ctx["new_key_fp"])

    def test_old_mapping_caches_old_key_after_rotation_and_key_remove(self):
        oldmap = self.state.mappings["oldmap"]
        newmap = self.state.mappings["newmap"]
        self.assertEqual(oldmap.key_fp, self.ctx["old_key_fp"])
        self.assertEqual(newmap.key_fp, self.ctx["new_key_fp"])
        self.assertEqual(oldmap.key_source, "keyring:kr-old")
        self.assertEqual(newmap.key_source, "keyring:kr-new")
        self.assertEqual(self.state.devices["/dev/vda"].header_key_fp,
                         self.ctx["new_key_fp"])
        self.assertEqual(self.state.keyring["kr-old"].status, "removed")
        self.assertIsNotNone(self.state.keyring["kr-old"].removed_seq)
        self.assertEqual(self.state.keyring["kr-new"].status, "present")
        self.assertEqual(self.state.keyring["kr-new"].key_fp, self.ctx["new_key_fp"])
        self.assertEqual(self.state.mappings["oldmap"].key_fp, self.ctx["old_key_fp"])

    def test_report_computes_effective_keys_and_ownership(self):
        codes = code_set(self.report)
        for code in (F_CONFLICT_DUAL_MAPPING, F_KEY_DIVERGENCE, F_STALE_KEY,
                     F_KEYRING_REMOVED, F_SUSPEND_FAILED):
            self.assertIn(code, codes, msg="missing finding %s" % code)

        self.assertEqual(len(self.report.conflicts), 1)
        conflict = self.report.conflicts[0]
        self.assertEqual(conflict["device"], "/dev/vda")
        self.assertEqual(conflict["kind"], "key-divergence")
        self.assertEqual(conflict["severity"], "critical")
        self.assertEqual(set(conflict["mappings"]), {"oldmap", "newmap"})
        self.assertEqual(conflict["stale_mappings"], ["oldmap"])
        self.assertEqual(conflict["current_mappings"], ["newmap"])
        self.assertEqual(conflict["authority_key_fp"], self.ctx["new_key_fp"])

        encryption = self.report.encryption[0]
        self.assertEqual(encryption["status"], "DIVERGENT")
        self.assertEqual(
            encryption["mapping_keys"],
            {"oldmap": self.ctx["old_key_fp"], "newmap": self.ctx["new_key_fp"]},
        )

        views = {view["name"]: view for view in self.report.mapping_views}
        old_view = views["oldmap"]
        self.assertEqual(old_view["key_verdict"], "stale")
        self.assertEqual(old_view["backing_canonical"], "/dev/vda")
        self.assertEqual(old_view["key_fp"], self.ctx["old_key_fp"])
        self.assertIn("newmap", old_view["shared_backing_with"])

        new_view = views["newmap"]
        self.assertEqual(new_view["key_verdict"], "match")
        self.assertEqual(new_view["backing_canonical"], "/dev/vda")
        self.assertIn("oldmap", new_view["shared_backing_with"])

    def test_example_json_fixture_matches_factory(self):
        scenario = load_example_scenario()
        self.assertEqual(len(scenario["events"]), len(self.scenario["events"]))
        state = replay(scenario["events"])
        report = analyze(state)
        self.assertEqual(state.mappings["oldmap"].key_fp, self.ctx["old_key_fp"])
        self.assertEqual(state.mappings["newmap"].key_fp, self.ctx["new_key_fp"])
        self.assertEqual(code_set(report), code_set(self.report))

    def test_passphrase_only_rotation_is_duplicate_not_divergence(self):
        events, fingerprints = build_race_events(
            late_unmount=False, suspend_fail=False, key_divergence=False
        )
        state = replay(events)
        report = analyze(state)
        codes = code_set(report)

        self.assertIn(F_CONFLICT_DUAL_MAPPING, codes)
        self.assertNotIn(F_KEY_DIVERGENCE, codes)
        self.assertNotIn(F_STALE_KEY, codes)

        conflict = report.conflicts[0]
        self.assertEqual(conflict["kind"], "duplicate-same-key")
        self.assertEqual(conflict["severity"], "error")
        self.assertEqual(conflict["key_groups"],
                         {fingerprints["old_fp"]: ["oldmap", "newmap"]})
        self.assertEqual(report.encryption[0]["status"], "DUPLICATE")

        entry = state.keyring["kr-old"]
        self.assertEqual(entry.key_fp, fingerprints["old_fp"])
        self.assertIsNotNone(entry.passphrase_fp)
        self.assertEqual(state.mappings["newmap"].key_fp, fingerprints["old_fp"])

    def test_unknown_event_type_is_recorded_not_raised(self):
        state = replay([{"type": "totally-unknown-event", "x": 1}])
        self.assertTrue(state.diagnostics)
        report = analyze(state)
        self.assertIn("INPUT_DIAGNOSTIC", code_set(report))


if __name__ == "__main__":
    unittest.main()
