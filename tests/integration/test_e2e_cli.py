#!/usr/bin/env python3
"""End-to-end integration tests for the Vilochan native CLI and binary ABI."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import diff_verify  # noqa: E402
import gen_fixtures  # noqa: E402


class TestVilochanE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        gen_fixtures.generate_all()
        cls.cli = diff_verify.find_cli_binary()

    def test_help_and_cli_error_codes(self) -> None:
        help_res = subprocess.run([str(self.cli), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(help_res.returncode, 0)
        self.assertIn("Usage:", help_res.stdout)

        missing = subprocess.run(
            [str(self.cli), "build/fixtures/does_not_exist.pcap"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(missing.returncode, 0)

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.pcap"
            bad.write_bytes(b"NOT_A_VALID_PCAP_FILE_HEADER_1234")
            bad_res = subprocess.run([str(self.cli), str(bad)], capture_output=True, text=True, check=False)
            self.assertEqual(bad_res.returncode, 1)
            self.assertIn("VLC_ERR_BAD_MAGIC", bad_res.stderr)

    def test_differential_abi_fixtures(self) -> None:
        self.assertEqual(diff_verify.verify_all(), 0)

    def test_human_report_mixed_attack(self) -> None:
        pcap = ROOT / "build/fixtures/mixed_attack_nano_be.pcap"
        res = subprocess.run([str(self.cli), str(pcap)], capture_output=True, text=True, check=True)
        self.assertIn("rule=SYN_SCAN", res.stdout)
        self.assertIn("rule=DNS_TUNNEL", res.stdout)
        self.assertIn("rule=CLEARTEXT_CREDS", res.stdout)
        self.assertIn("admin:pass123", res.stdout)
        self.assertIn("rule=C2_BEACON", res.stdout)


if __name__ == "__main__":
    unittest.main()
