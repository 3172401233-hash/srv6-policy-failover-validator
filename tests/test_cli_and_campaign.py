import io
import json
import contextlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from srv6_generation_validator.acceptance import run_campaign
from srv6_generation_validator.cli import main

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def test_module_json_safe_run(self):
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "srv6_generation_validator",
                "run",
                "--mode",
                "safe",
                "--seed",
                "7",
                "--json",
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        report = json.loads(completed.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(len(report["checks"]), 12)
        self.assertEqual(report["traffic"]["switch_lost"], 0)

    def test_validate_strict_passes_with_negative_baseline(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(["validate", "--seed", "7", "--strict"])
        self.assertEqual(code, 0)
        self.assertIn("SRv6 代次一致性验证", output.getvalue())

    def test_acceptance_quick_without_writing_report(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                ["acceptance", "--seeds", "7", "--no-write-report", "--fail-on-failure"]
            )
        self.assertEqual(code, 0)
        self.assertIn("overall=PASS", output.getvalue())

    def test_run_writes_json_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            code = main(
                [
                    "run",
                    "--mode",
                    "safe",
                    "--seed",
                    "42",
                    "--output",
                    str(path),
                ]
            )
            self.assertEqual(code, 0)
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["seed"], 42)


class CampaignTests(unittest.TestCase):
    def test_three_seed_campaign_passes_and_detects_legacy(self):
        campaign = run_campaign([7, 42, 101])
        self.assertTrue(campaign["pass"])
        self.assertTrue(campaign["gates"]["allSafeSeedsPass"])
        self.assertTrue(campaign["gates"]["legacyPathologiesDetected"])
        self.assertTrue(campaign["gates"]["deterministicReplay"])
        self.assertEqual(len(campaign["safeReports"]), 3)
        self.assertTrue(campaign["legacyBaseline"]["evidence"]["all_detected"])
        for digest in campaign["replayDigests"].values():
            self.assertTrue(digest["stable"])


if __name__ == "__main__":
    unittest.main()
