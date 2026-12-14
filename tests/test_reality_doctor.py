"""Tests for reality-doctor. Run: python3 -m unittest discover -s tests"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import reality_doctor as rd  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
FAKE_SECRETS = (
    "FAKE_PRIVATE_KEY", "FAKE_PASSWORD", "FAKE_OBFS_PASSWORD",
    "00000000-1111-2222-3333-444444444444",
)


def statuses(report, needle):
    return [r.status for r in report.results if needle in r.title]


class XrayTests(unittest.TestCase):
    def test_steal_self_passes(self):
        report = rd.Report()
        rd.check_xray(report, FIXTURES / "xray-steal-self.json")
        self.assertIn(rd.PASS, statuses(report, "steal-self"))
        self.assertIn(rd.PASS, statuses(report, "zero-log"))
        self.assertFalse(report.has_fail)

    def test_big_cdn_dest_fails(self):
        report = rd.Report()
        rd.check_xray(report, FIXTURES / "xray-external-dest.json")
        self.assertIn(rd.FAIL, statuses(report, "big CDN"))
        self.assertIn(rd.WARN, statuses(report, "external host"))
        self.assertIn(rd.WARN, statuses(report, "Logging"))
        self.assertTrue(report.has_fail)

    def test_comments_tolerated_and_secrets_not_printed(self):
        report = rd.Report()
        rd.check_xray(report, FIXTURES / "xray-steal-self.json")
        text = rd.render_text(report) + rd.render_json(report)
        for secret in FAKE_SECRETS:
            self.assertNotIn(secret, text)

    def test_host_of(self):
        self.assertEqual(rd.host_of("127.0.0.1:8443"), "127.0.0.1")
        self.assertEqual(rd.host_of("[::1]:443"), "[::1]")
        self.assertEqual(rd.host_of("example.com:443"), "example.com")


class HysteriaTests(unittest.TestCase):
    def test_fixture(self):
        report, certs = rd.Report(), []
        rd.check_hysteria(report, FIXTURES / "hysteria.yaml", certs)
        self.assertIn(rd.PASS, statuses(report, "Authentication"))
        self.assertIn(rd.PASS, statuses(report, "Masquerade"))
        text = rd.render_text(report)
        for secret in FAKE_SECRETS:
            self.assertNotIn(secret, text)

    def test_missing_auth_fails(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.yaml"
            p.write_text("listen: :8443\n", encoding="utf-8")
            report, certs = rd.Report(), []
            rd.check_hysteria(report, p, certs)
            self.assertIn(rd.FAIL, statuses(report, "No authentication"))


class ClashTests(unittest.TestCase):
    def test_good_config_passes(self):
        report = rd.Report()
        rd.check_clash(report, FIXTURES / "clash-good.yaml")
        self.assertIn(rd.PASS, statuses(report, "MLKEM768 support correctly"))
        self.assertIn(rd.PASS, statuses(report, "udp enabled"))
        self.assertIn(rd.PASS, statuses(report, "packet-encoding xudp"))
        self.assertFalse(report.has_fail)

    def test_bad_mlkem_placement_fails(self):
        report = rd.Report()
        rd.check_clash(report, FIXTURES / "clash-bad-mlkem.yaml")
        self.assertIn(rd.FAIL, statuses(report, "outside reality-opts"))
        self.assertIn(rd.WARN, statuses(report, "udp not enabled"))
        self.assertIn(rd.WARN, statuses(report, "packet-encoding is not xudp"))
        text = rd.render_text(report)
        for secret in FAKE_SECRETS:
            self.assertNotIn(secret, text)


class FilePermTests(unittest.TestCase):
    def test_modes(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "miku.yaml"
            p.write_text("proxies: []\n", encoding="utf-8")
            os.chmod(p, 0o644)
            report = rd.Report()
            rd.check_file_perm(report, p)
            self.assertIn(rd.PASS, statuses(report, "mode 644"))
            os.chmod(p, 0o640)
            report = rd.Report()
            rd.check_file_perm(report, p)
            self.assertIn(rd.WARN, statuses(report, "mode 640"))


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = rd.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_exit_code_ok(self):
        code, out, _ = self.run_cli([
            "--xray", str(FIXTURES / "xray-steal-self.json"),
            "--clash", str(FIXTURES / "clash-good.yaml"),
            "--no-host-checks"])
        self.assertEqual(code, 0)
        self.assertIn("Summary:", out)

    def test_exit_code_fail(self):
        code, _, _ = self.run_cli([
            "--xray", str(FIXTURES / "xray-external-dest.json"),
            "--no-host-checks"])
        self.assertEqual(code, 1)

    def test_exit_code_missing_file(self):
        code, _, err = self.run_cli(["--xray", "/nonexistent/config.json"])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_json_output(self):
        code, out, _ = self.run_cli([
            "--clash", str(FIXTURES / "clash-good.yaml"),
            "--no-host-checks", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["tool"], "reality-doctor")
        self.assertGreater(data["summary"]["PASS"], 0)


if __name__ == "__main__":
    unittest.main()
