"""CLI smoke tests for validate / reboot / JSON output."""

import contextlib
import io
import json
import unittest

from dmcrypt_validator.cli import main

from tests.support import EXAMPLE_PATH


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rc = main(list(args))
        return rc, buffer.getvalue()

    def test_validate_text_report(self):
        rc, output = self.run_cli("validate", EXAMPLE_PATH, "--no-fail")
        self.assertEqual(rc, 0)
        self.assertIn("dm-crypt 状态验证报告", output)
        self.assertIn("oldmap", output)
        self.assertIn("newmap", output)
        self.assertIn("恢复顺序", output)
        self.assertIn("ENC_KEY_DIVERGENCE", output)
        self.assertIn("/dev/vda", output)

    def test_validate_json_report(self):
        rc, output = self.run_cli("validate", EXAMPLE_PATH, "--json", "--no-fail")
        self.assertEqual(rc, 0)
        data = json.loads(output)
        self.assertEqual(data["conflicts"][0]["kind"], "key-divergence")
        self.assertEqual(data["encryption"][0]["status"], "DIVERGENT")
        self.assertTrue(data["recovery"])
        self.assertEqual([step["order"] for step in data["recovery"]],
                         list(range(1, len(data["recovery"]) + 1)))

    def test_validate_returns_nonzero_for_conflicted_scenario(self):
        rc, output = self.run_cli("validate", EXAMPLE_PATH)
        self.assertEqual(rc, 1)
        self.assertIn("ENC_KEY_DIVERGENCE", output)

    def test_validate_at_prefix_shows_mount_competition(self):
        # The example has 15 events; event 15 is the late umount.
        rc, output = self.run_cli("validate", EXAMPLE_PATH, "--at", "14",
                                  "--json", "--no-fail")
        self.assertEqual(rc, 0)
        data = json.loads(output)
        codes = {f["code"] for f in data["findings"]}
        self.assertIn("MOUNT_COMPETITION", codes)

    def test_reboot_subcommand_with_correct_persistence_is_healthy(self):
        rc, output = self.run_cli("reboot", EXAMPLE_PATH, "--json", "--no-fail")
        self.assertEqual(rc, 0)
        data = json.loads(output)
        self.assertTrue(data["summary"]["healthy"],
                        msg=json.dumps(data["findings"], ensure_ascii=False, indent=2))
        self.assertEqual(data["summary"]["mappings_active"], 1)
        self.assertEqual(data["mapping_views"][0]["name"], "data")

    def test_bare_path_argument_treated_as_validate(self):
        rc, output = self.run_cli(EXAMPLE_PATH, "--no-fail")
        self.assertEqual(rc, 0)
        self.assertIn("dm-crypt 状态验证报告", output)


if __name__ == "__main__":
    unittest.main()
