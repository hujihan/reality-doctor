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
    "admin@example.com",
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



class SingBoxTests(unittest.TestCase):
    def test_steal_self_passes(self):
        report, certs = rd.Report(), []
        rd.check_singbox(report, FIXTURES / "singbox-steal-self.json", certs)
        self.assertIn(rd.PASS, statuses(report, "handshake.server is local"))
        self.assertIn(rd.PASS, statuses(report, "zero-log"))
        self.assertIn(rd.PASS, statuses(report, "users configured"))
        self.assertIn(rd.PASS, statuses(report, "private_key configured"))
        self.assertIn(rd.PASS, statuses(report, "TLS enabled"))
        self.assertFalse(report.has_fail)
        text = rd.render_text(report) + rd.render_json(report)
        for secret in FAKE_SECRETS:
            self.assertNotIn(secret, text)

    def test_big_cdn_handshake_fails(self):
        report, certs = rd.Report(), []
        rd.check_singbox(
            report, FIXTURES / "singbox-external-handshake.json", certs)
        self.assertIn(rd.FAIL, statuses(report, "handshake.server is a big CDN"))
        self.assertIn(rd.WARN, statuses(report, "Logging"))
        self.assertIn(rd.WARN, statuses(report, "no users configured"))
        self.assertIn(rd.FAIL, statuses(report, "TLS not enabled"))
        self.assertTrue(report.has_fail)
        text = rd.render_text(report)
        for secret in FAKE_SECRETS:
            self.assertNotIn(secret, text)


class XverTests(unittest.TestCase):
    def _report_for_dest(self, dest):
        cfg = {
            "log": {"access": "none", "error": "none", "loglevel": "none"},
            "inbounds": [{
                "port": 443, "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {
                        "dest": dest, "xver": 1,
                        "serverNames": ["node.example.com"],
                        "privateKey": "FAKE_PRIVATE_KEY_DO_NOT_USE",
                        "shortIds": ["0123456789abcdef"],
                    },
                },
            }],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            report = rd.Report()
            rd.check_xray(report, p)
            return report

    def test_xver_local_dest_is_info(self):
        report = self._report_for_dest("127.0.0.1:8443")
        self.assertIn(rd.INFO, statuses(report, "xver=1"))

    def test_xver_external_dest_warns(self):
        report = self._report_for_dest("203.0.113.10:443")
        self.assertIn(rd.WARN, statuses(report, "xver=1"))


class HysteriaAcmeTests(unittest.TestCase):
    def test_acme_mode(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.yaml"
            p.write_text(
                "listen: :8443\n\n"
                "acme:\n"
                "  domains:\n"
                "    - node.example.com\n"
                "  email: admin@example.com\n\n"
                "auth:\n"
                "  type: password\n"
                "  password: FAKE_PASSWORD_DO_NOT_USE\n\n"
                "masquerade:\n"
                "  type: file\n"
                "  file:\n"
                "    dir: /var/www/decoy\n",
                encoding="utf-8")
            report, certs = rd.Report(), []
            rd.check_hysteria(report, p, certs)
            self.assertIn(rd.PASS, statuses(report, "ACME domains"))
            self.assertIn(rd.PASS, statuses(report, "ACME email"))
            self.assertIn(rd.INFO, statuses(report, "managed by ACME"))
            self.assertNotIn(rd.WARN, statuses(report, "No tls section"))
            self.assertFalse(report.has_fail)
            text = rd.render_text(report) + rd.render_json(report)
            for secret in FAKE_SECRETS:
                self.assertNotIn(secret, text)

    def test_acme_missing_email_warns(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.yaml"
            p.write_text(
                "listen: :8443\n\n"
                "acme:\n"
                "  domains:\n"
                "    - node.example.com\n\n"
                "auth:\n"
                "  type: password\n"
                "  password: FAKE_PASSWORD_DO_NOT_USE\n",
                encoding="utf-8")
            report, certs = rd.Report(), []
            rd.check_hysteria(report, p, certs)
            self.assertIn(rd.WARN, statuses(report, "ACME email missing"))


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

    def test_singbox_exit_codes(self):
        code, out, _ = self.run_cli([
            "--singbox", str(FIXTURES / "singbox-steal-self.json"),
            "--no-host-checks"])
        self.assertEqual(code, 0)
        self.assertIn("[sing-box]", out)
        code, _, _ = self.run_cli([
            "--singbox", str(FIXTURES / "singbox-external-handshake.json"),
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
