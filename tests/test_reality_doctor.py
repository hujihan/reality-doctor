"""Tests for reality-doctor. Run: python3 -m unittest discover -s tests"""

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import reality_doctor as rd  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
FAKE_SECRETS = (
    "FAKE_PRIVATE_KEY", "FAKE_PUBLIC_KEY", "FAKE_PASSWORD",
    "FAKE_OBFS_PASSWORD",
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


class SingBoxClientTests(unittest.TestCase):
    """sing-box client outbound checks (VLESS / Hysteria2).

    Server address, server_name and credentials are presence-only:
    fixture values must never appear in the report.
    """

    def _report_for_outbounds(self, outbounds):
        # No inbounds at all: a client-only config must still audit.
        cfg = {"log": {"disabled": True}, "outbounds": outbounds}
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            report, certs = rd.Report(), []
            rd.check_singbox(report, p, certs)
            return report

    def test_good_client_passes(self):
        report, certs = rd.Report(), []
        rd.check_singbox(report, FIXTURES / "singbox-client-good.json", certs)
        self.assertIn(rd.PASS, statuses(report, "REALITY enabled"))
        self.assertIn(rd.PASS, statuses(report, "public_key configured"))
        self.assertIn(rd.PASS, statuses(report, "short_id configured"))
        self.assertIn(rd.PASS, statuses(report, "uTLS enabled"))
        self.assertIn(rd.PASS, statuses(report, "flow xtls-rprx-vision"))
        self.assertIn(rd.PASS, statuses(report, "packet_encoding xudp"))
        self.assertIn(rd.PASS, statuses(report, "TLS enabled"))
        self.assertFalse(report.has_fail)
        text = rd.render_text(report) + rd.render_json(report)
        self.assertNotIn("node.example.com", text)
        for secret in FAKE_SECRETS:
            self.assertNotIn(secret, text)

    def test_bad_client_warns_and_fails(self):
        report, certs = rd.Report(), []
        rd.check_singbox(report, FIXTURES / "singbox-client-bad.json", certs)
        self.assertIn(rd.FAIL, statuses(report, "public_key missing"))
        self.assertIn(rd.WARN, statuses(report, "short_id missing"))
        self.assertIn(rd.WARN, statuses(report, "server_name missing"))
        self.assertIn(rd.WARN, statuses(report, "uTLS not enabled"))
        self.assertIn(rd.WARN, statuses(report, "tls.insecure is true"))
        self.assertIn(rd.WARN, statuses(report, "packet_encoding is packetaddr"))
        self.assertIn(rd.WARN, statuses(report, "network is tcp only"))
        self.assertIn(rd.INFO, statuses(report, "flow not set"))
        self.assertTrue(report.has_fail)
        text = rd.render_text(report) + rd.render_json(report)
        self.assertNotIn("203.0.113.10", text)
        for secret in FAKE_SECRETS:
            self.assertNotIn(secret, text)

    def test_client_only_config_without_inbounds(self):
        report = self._report_for_outbounds([{
            "type": "vless", "tag": "vless-out",
            "server": "node.example.com", "server_port": 443,
            "uuid": "00000000-1111-2222-3333-444444444444",
            "flow": "xtls-rprx-vision",
            # packet_encoding absent: xudp is the sing-box default.
            "tls": {
                "enabled": True, "server_name": "node.example.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": "FAKE_PUBLIC_KEY_DO_NOT_USE",
                    "short_id": "0123456789abcdef",
                },
            },
        }])
        self.assertIn(rd.PASS, statuses(report, "REALITY enabled"))
        self.assertIn(rd.PASS, statuses(report, "packet_encoding xudp"))
        self.assertEqual(statuses(report, "No inbounds"), [])
        self.assertFalse(report.has_fail)

    def test_reality_without_tls_enabled_fails(self):
        report = self._report_for_outbounds([{
            "type": "vless", "tag": "vless-out",
            "server": "node.example.com", "server_port": 443,
            "uuid": "00000000-1111-2222-3333-444444444444",
            "tls": {"reality": {
                "enabled": True,
                "public_key": "FAKE_PUBLIC_KEY_DO_NOT_USE",
                "short_id": "0123456789abcdef",
            }},
        }])
        self.assertIn(rd.FAIL, statuses(report, "tls.enabled is not true"))
        self.assertTrue(report.has_fail)

    def test_plaintext_vless_warns_hy2_without_tls_fails(self):
        report = self._report_for_outbounds([
            {"type": "vless", "tag": "vless-out",
             "server": "node.example.com", "server_port": 443,
             "uuid": "00000000-1111-2222-3333-444444444444"},
            {"type": "hysteria2", "tag": "hy2-out",
             "server": "node.example.com", "server_port": 8443,
             "password": "FAKE_PASSWORD_DO_NOT_USE"},
        ])
        tls_statuses = statuses(report, "TLS not enabled")
        self.assertIn(rd.WARN, tls_statuses)   # plaintext VLESS
        self.assertIn(rd.FAIL, tls_statuses)   # Hysteria2 requires TLS
        self.assertTrue(report.has_fail)

    def test_missing_server_and_credentials_fail(self):
        report = self._report_for_outbounds([
            {"type": "vless", "tag": "vless-out"},
            {"type": "hysteria2", "tag": "hy2-out"},
        ])
        self.assertEqual(statuses(report, "server missing"),
                         [rd.FAIL, rd.FAIL])
        self.assertIn(rd.FAIL, statuses(report, "uuid missing"))
        self.assertIn(rd.FAIL, statuses(report, "password missing"))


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


class PanelTests(unittest.TestCase):
    """Panel auto-detection: existence only, databases never read.
    All paths are fake temp-dir layouts; no real panel involved."""

    def _layout(self, td):
        root = Path(td)
        return {
            "xui_config": root / "x-ui" / "bin" / "config.json",
            "xui_db": root / "etc-x-ui" / "x-ui.db",
            "sui_db": root / "s-ui" / "db" / "s-ui.db",
        }

    def _write(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_panel_paths_are_default_candidates(self):
        self.assertEqual(rd.PANEL_XUI_CONFIG,
                         "/usr/local/x-ui/bin/config.json")
        self.assertEqual(rd.PANEL_XUI_DB, "/etc/x-ui/x-ui.db")
        self.assertEqual(rd.PANEL_SUI_DB, "/usr/local/s-ui/db/s-ui.db")
        self.assertIn(rd.PANEL_XUI_CONFIG, rd.DEFAULT_XRAY_PATHS)

    def test_panel_config_detected_and_audited(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._layout(td)
            self._write(paths["xui_config"], (FIXTURES / "xray-steal-self.json")
                        .read_text(encoding="utf-8"))
            self._write(paths["xui_db"], "FAKE_DB_CONTENT")
            report = rd.Report()
            found = rd.check_panels(
                report, audited_xray_path=paths["xui_config"], **paths)
            rd.check_xray(report, paths["xui_config"])
            self.assertTrue(found)
            self.assertIn(rd.INFO, statuses(report, "panel-generated"))
            self.assertIn(rd.PASS, statuses(report, "steal-self"))
            text = rd.render_text(report)
            self.assertIn("overwritten", text)
            self.assertIn("panel UI", text)
            self.assertNotIn("FAKE_DB_CONTENT", text)
            for secret in FAKE_SECRETS:
                self.assertNotIn(secret, text)

    def test_panel_config_present_but_not_audited(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._layout(td)
            self._write(paths["xui_config"], "{}")
            report = rd.Report()
            self.assertTrue(rd.check_panels(report, **paths))
            self.assertIn(rd.INFO, statuses(report, "config present"))
            fixes = [r.fix for r in report.results if r.fix]
            self.assertTrue(any("--xray" in f for f in fixes))

    def test_xui_db_without_config_warns(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._layout(td)
            self._write(paths["xui_db"], "FAKE_DB_CONTENT")
            report = rd.Report()
            self.assertTrue(rd.check_panels(report, **paths))
            self.assertIn(rd.WARN, statuses(report, "no generated"))
            text = rd.render_text(report)
            self.assertIn("may not be running", text)
            self.assertNotIn("FAKE_DB_CONTENT", text)

    def test_sui_db_reported_not_read(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._layout(td)
            # Junk that must never appear in the report: proves the
            # database file is not opened.
            self._write(paths["sui_db"],
                        "FAKE_PASSWORD_DO_NOT_USE "
                        "00000000-1111-2222-3333-444444444444")
            report = rd.Report()
            self.assertTrue(rd.check_panels(report, **paths))
            self.assertIn(rd.WARN, statuses(report, "not audited"))
            fixes = [r.fix for r in report.results if r.fix]
            self.assertTrue(any("--singbox" in f for f in fixes))
            text = rd.render_text(report) + rd.render_json(report)
            for secret in FAKE_SECRETS:
                self.assertNotIn(secret, text)

    def test_sui_with_singbox_audited_is_info(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._layout(td)
            self._write(paths["sui_db"], "FAKE_DB_CONTENT")
            report = rd.Report()
            rd.check_panels(report, singbox_audited=True, **paths)
            self.assertIn(rd.INFO, statuses(report, "s-ui panel detected"))
            self.assertNotIn(rd.WARN, statuses(report, "s-ui"))

    def test_no_panels_no_results(self):
        with tempfile.TemporaryDirectory() as td:
            report = rd.Report()
            self.assertFalse(rd.check_panels(report, **self._layout(td)))
            self.assertEqual(report.results, [])

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = rd.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_auto_detects_panel_config(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._layout(td)
            self._write(paths["xui_config"], (FIXTURES / "xray-steal-self.json")
                        .read_text(encoding="utf-8"))
            with mock.patch.object(
                    rd, "DEFAULT_XRAY_PATHS", (str(paths["xui_config"]),)), \
                 mock.patch.object(rd, "DEFAULT_SINGBOX_PATHS", ()), \
                 mock.patch.object(rd, "DEFAULT_HYSTERIA_PATHS", ()), \
                 mock.patch.object(rd, "PANEL_XUI_CONFIG",
                                   str(paths["xui_config"])), \
                 mock.patch.object(rd, "PANEL_XUI_DB", str(paths["xui_db"])), \
                 mock.patch.object(rd, "PANEL_SUI_DB", str(paths["sui_db"])):
                code, out, err = self._run_cli(["--no-host-checks"])
            self.assertEqual(code, 0)
            self.assertIn("[Panels]", out)
            self.assertIn("panel-generated", out)
            self.assertIn("[Xray]", out)
            self.assertNotIn("No config arguments", err)

    def test_cli_sui_only_suppresses_no_config_hint(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._layout(td)
            self._write(paths["sui_db"], "FAKE_DB_CONTENT")
            with mock.patch.object(rd, "DEFAULT_XRAY_PATHS", ()), \
                 mock.patch.object(rd, "DEFAULT_SINGBOX_PATHS", ()), \
                 mock.patch.object(rd, "DEFAULT_HYSTERIA_PATHS", ()), \
                 mock.patch.object(rd, "PANEL_XUI_CONFIG",
                                   str(paths["xui_config"])), \
                 mock.patch.object(rd, "PANEL_XUI_DB", str(paths["xui_db"])), \
                 mock.patch.object(rd, "PANEL_SUI_DB", str(paths["sui_db"])):
                code, out, err = self._run_cli(["--no-host-checks"])
            self.assertEqual(code, 0)
            self.assertIn("not audited", out)
            self.assertNotIn("No config arguments", err)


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

    def test_singbox_client_exit_codes(self):
        code, out, _ = self.run_cli([
            "--singbox", str(FIXTURES / "singbox-client-good.json"),
            "--no-host-checks"])
        self.assertEqual(code, 0)
        self.assertIn("[sing-box client]", out)
        self.assertIn("reality-doctor 0.5.0", out)
        code, out, _ = self.run_cli([
            "--singbox", str(FIXTURES / "singbox-client-bad.json"),
            "--no-host-checks"])
        self.assertEqual(code, 1)
        self.assertIn("tls.insecure is true", out)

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


class FixDryRunTests(unittest.TestCase):
    """--fix prints diffs only: input files must stay byte-identical."""

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = rd.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _copies(self, td):
        paths = {}
        for name in ("xray-external-dest.json", "clash-bad-mlkem.yaml",
                     "singbox-client-bad.json"):
            dst = Path(td) / name
            dst.write_bytes((FIXTURES / name).read_bytes())
            paths[name] = dst
        return paths

    @staticmethod
    def _hashes(paths):
        return {n: hashlib.sha256(p.read_bytes()).hexdigest()
                for n, p in paths.items()}

    def test_fix_prints_diffs_and_never_writes(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._copies(td)
            before = self._hashes(paths)
            code, out, _ = self.run_cli([
                "--xray", str(paths["xray-external-dest.json"]),
                "--clash", str(paths["clash-bad-mlkem.yaml"]),
                "--singbox", str(paths["singbox-client-bad.json"]),
                "--no-host-checks", "--fix"])
            self.assertEqual(code, 1)  # exit codes unchanged by --fix
            self.assertEqual(before, self._hashes(paths))
            self.assertIn("dry-run only: nothing will be written", out)
            self.assertIn("[Fix preview", out)
            # Xray zero-log, sing-box insecure, mihomo placement/udp/xudp.
            self.assertIn('+    "access": "none"', out)
            self.assertIn('+    "error": "none"', out)
            self.assertIn('+    "loglevel": "none"', out)
            self.assertIn('-        "insecure": true', out)
            self.assertIn('+        "insecure": false', out)
            self.assertIn("-    support-x25519mlkem768: true", out)
            self.assertIn("+      support-x25519mlkem768: true", out)
            self.assertIn("+    udp: true", out)
            self.assertIn("+    packet-encoding: xudp", out)
            # Secrets / server addresses never appear, even in diffs.
            for secret in FAKE_SECRETS:
                self.assertNotIn(secret, out)
            self.assertNotIn("203.0.113.10", out.split("[Fix preview")[1])

    def test_fix_json_includes_fixes(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._copies(td)
            before = self._hashes(paths)
            code, out, _ = self.run_cli([
                "--clash", str(paths["clash-bad-mlkem.yaml"]),
                "--no-host-checks", "--fix", "--json"])
            self.assertEqual(code, 1)
            self.assertEqual(before, self._hashes(paths))
            data = json.loads(out)
            self.assertEqual(len(data["fixes"]), 1)
            fix = data["fixes"][0]
            self.assertEqual(set(fix), {"file", "description", "diff"})
            self.assertIn("clash-bad-mlkem.yaml", fix["file"])
            self.assertIn("+    udp: true", fix["diff"])
            for secret in FAKE_SECRETS:
                self.assertNotIn(secret, out)

    def test_fix_never_suggests_dest_value(self):
        # Logging already off, only problem is a big-CDN dest: no diff
        # may be generated for dest (needs the user's decoy setup).
        cfg = {"log": {"access": "none", "error": "none",
                       "loglevel": "none"},
               "inbounds": [{"port": 443, "protocol": "vless",
                             "streamSettings": {
                                 "security": "reality",
                                 "realitySettings": {
                                     "dest": "www.microsoft.com:443",
                                     "serverNames": ["www.microsoft.com"],
                                     "shortIds": ["0123456789abcdef"]}}}]}
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            code, out, _ = self.run_cli(
                ["--xray", str(p), "--no-host-checks", "--fix"])
            self.assertEqual(code, 1)
            self.assertEqual(
                digest, hashlib.sha256(p.read_bytes()).hexdigest())
            self.assertIn("No safe automatic fix suggestions", out)
            self.assertIn("steal-self", out)  # textual advice stands
            self.assertNotIn("+++ b/", out)

    def test_fix_help_says_never_writes(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit):
            rd.main(["--help"])
        self.assertIn("--fix", out.getvalue())
        self.assertIn("Never writes files", out.getvalue())


if __name__ == "__main__":
    unittest.main()
