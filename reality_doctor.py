#!/usr/bin/env python3
"""reality-doctor — read-only security audit for self-hosted Xray/sing-box/Hysteria2 nodes.

Single file, Python 3 standard library only, works offline, never modifies
anything, and never prints secrets (passwords, private keys, UUIDs).

Usage:
    python3 reality_doctor.py [--xray PATH] [--singbox PATH]
                              [--hysteria PATH] [--clash PATH]
                              [--cert PATH ...]
                              [--file-perm PATH ...] [--json]
                              [--no-host-checks]

With no config arguments it auto-detects common config paths.
Exit codes: 0 = no FAIL, 1 = at least one FAIL, 2 = usage/file error.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

__version__ = "0.2.0"

PASS, WARN, FAIL, INFO = "PASS", "WARN", "FAIL", "INFO"

# External REALITY targets that make fallback-relay abuse worthwhile:
# unauthenticated connections are forwarded to the target, so pointing
# dest at a big shared CDN / popular site lets strangers burn your
# bandwidth through your server without any credentials.
BIG_TARGET_MARKERS = (
    "microsoft.com", "apple.com", "cloudflare", "akamai", "fastly",
    "cloudfront", "amazonaws", "google",
)

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}

DEFAULT_XRAY_PATHS = (
    "/usr/local/etc/xray/config.json",
    "/etc/xray/config.json",
    "/usr/local/etc/xray/config.jsonc",
    "/etc/v2ray/config.json",
)
DEFAULT_SINGBOX_PATHS = (
    "/etc/sing-box/config.json",
    "/usr/local/etc/sing-box/config.json",
)
DEFAULT_HYSTERIA_PATHS = (
    "/etc/hysteria/config.yaml",
    "/etc/hysteria/config.yml",
    "/etc/hysteria2/config.yaml",
    "/etc/hysteria2/config.yml",
    "/usr/local/etc/hysteria/config.yaml",
)


@dataclass
class Result:
    section: str
    status: str
    title: str
    detail: str = ""
    fix: str = ""


@dataclass
class Report:
    results: list[Result] = field(default_factory=list)
    checked: list[str] = field(default_factory=list)

    def add(self, section, status, title, detail="", fix=""):
        self.results.append(Result(section, status, title, detail, fix))

    def counts(self):
        c = {PASS: 0, WARN: 0, FAIL: 0, INFO: 0}
        for r in self.results:
            c[r.status] += 1
        return c

    @property
    def has_fail(self):
        return any(r.status == FAIL for r in self.results)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def strip_json_comments(text: str) -> str:
    """Remove // and /* */ comments from JSONC without touching strings."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            i += 2
            while i < n and not text.startswith("*/", i):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def host_of(dest: str) -> str:
    """Extract the host part of a REALITY dest like 'example.com:443'."""
    dest = dest.strip()
    if dest.startswith("["):  # [::1]:443
        end = dest.find("]")
        return dest[: end + 1] if end != -1 else dest
    return dest.rsplit(":", 1)[0] if ":" in dest else dest


def run_quiet(cmd, timeout=5):
    """Run a read-only command; return stdout or None on any failure."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def check_fallback_host(report, section, label, host, noun):
    """Classify a REALITY fallback target host (Xray dest / sing-box
    handshake.server). Returns "local", "big", or "external"."""
    if host in LOCAL_HOSTS:
        report.add(section, PASS, f"{label}: {noun} is local (steal-self)",
                   f"{noun} host {host} — unauthenticated connections fall back "
                   "to your own decoy, so there is nothing external to relay.")
        return "local"
    if any(m in host for m in BIG_TARGET_MARKERS):
        report.add(section, FAIL, f"{label}: {noun} is a big CDN/popular site",
                   f"{noun} host {host}. Unauthenticated REALITY connections are "
                   "forwarded to the target, so anyone who finds this port can "
                   "use your server as a relay to that site and burn your "
                   "bandwidth — no UUID or key needed, and panel stats may "
                   "not show the fallback traffic.",
                   "Switch to steal-self: run a local decoy (e.g. nginx on "
                   f"127.0.0.1:8443) and set {noun} to it.")
        return "big"
    report.add(section, WARN, f"{label}: {noun} is an external host",
               f"{noun} host {host}. Unauthenticated connections fall back "
               "to that host through your server; if it is popular or "
               "shared, third parties can relay traffic through you.",
               "Prefer steal-self (127.0.0.1:<decoy-port>) unless "
               "you have a specific reason not to.")
    return "external"


# --------------------------------------------------------------------------
# Xray checks
# --------------------------------------------------------------------------

def check_xray(report: Report, path: Path) -> None:
    section = "Xray"
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
        cfg = json.loads(strip_json_comments(raw))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot parse Xray config {path}: {exc}") from exc
    report.checked.append(f"xray: {path}")

    # --- logging / zero-log ---
    log = cfg.get("log") or {}
    access, error, level = log.get("access"), log.get("error"), log.get("loglevel")
    if level == "none" or (access in (None, "none") and error in (None, "none")):
        report.add(section, PASS, "Logging disabled (zero-log)",
                   "access/error logs are off or loglevel is none.")
    else:
        report.add(section, WARN, "Logging appears enabled",
                   "access/error logging can record client IPs and destinations.",
                   'Set "log": {"access": "none", "error": "none", "loglevel": "none"} '
                   "if you do not need logs.")

    inbounds = cfg.get("inbounds") or []
    reality_inbounds = []
    for ib in inbounds:
        stream = ib.get("streamSettings") or {}
        if (stream.get("security") == "reality"
                or "realitySettings" in stream):
            reality_inbounds.append(ib)

    if not reality_inbounds:
        report.add(section, INFO, "No REALITY inbound found",
                   "Nothing to audit for REALITY fallback behaviour.")
        return

    for idx, ib in enumerate(reality_inbounds, 1):
        stream = ib.get("streamSettings") or {}
        rs = stream.get("realitySettings") or {}
        label = f"REALITY inbound #{idx}"
        if ib.get("port"):
            label += f" (port {ib['port']})"

        # --- dest / target ---
        dest = rs.get("dest") or rs.get("target") or ""
        dest_kind = None
        if not dest:
            report.add(section, WARN, f"{label}: no dest/target set",
                       "Without a dest, fallback behaviour is undefined.",
                       "Point dest at a local decoy, e.g. 127.0.0.1:8443 (steal-self).")
        else:
            host = host_of(str(dest)).lower()
            dest_kind = check_fallback_host(report, section, label, host, "dest")

        # --- xver / PROXY protocol ---
        try:
            xver = int(rs.get("xver") or 0)
        except (TypeError, ValueError):
            xver = 0
        if xver > 0:
            if dest_kind == "local":
                report.add(section, INFO,
                           f"{label}: xver={xver} (PROXY protocol to dest)",
                           "Xray prepends a PROXY-protocol header when forwarding "
                           "fallback connections to dest. That is fine if your "
                           "local decoy expects it (e.g. nginx proxy_protocol); "
                           "if the decoy does not, fallback connections will "
                           "look broken.")
            else:
                report.add(section, WARN,
                           f"{label}: xver={xver} with a non-local dest",
                           "Xray prepends a PROXY-protocol header when forwarding "
                           "fallback connections to dest. An external dest does "
                           "not expect that header, so fallback behaviour is "
                           "risky/confusing and can fingerprint the node.",
                           "Set xver to 0 unless dest is a local decoy that "
                           "expects PROXY protocol.")

        # --- fallback rate limits ---
        if "limitFallbackUpload" in rs or "limitFallbackDownload" in rs:
            report.add(section, PASS, f"{label}: fallback rate limits set",
                       "limitFallbackUpload/Download present.")
        else:
            report.add(section, INFO, f"{label}: no fallback rate limits",
                       "limitFallbackUpload/Download are unset (the default). "
                       "Enabling them caps fallback abuse but can create a "
                       "behavioural fingerprint; with a steal-self dest they "
                       "are usually unnecessary.")

        # --- serverNames / shortIds (presence only, never values) ---
        names = rs.get("serverNames") or []
        if names:
            report.add(section, PASS, f"{label}: serverNames configured",
                       f"{len(names)} name(s) present (values not printed).")
        else:
            report.add(section, WARN, f"{label}: serverNames missing/empty",
                       "Clients need a serverName that matches the dest/decoy.",
                       "Set serverNames to your decoy domain.")
        short_ids = rs.get("shortIds")
        if short_ids:
            report.add(section, PASS, f"{label}: shortIds configured",
                       f"{len(short_ids)} shortId(s) present (values not printed).")
        else:
            report.add(section, WARN, f"{label}: shortIds missing/empty",
                       "An empty shortIds list weakens client authentication.",
                       "Generate at least one random shortId (openssl rand -hex 8).")


# --------------------------------------------------------------------------
# sing-box checks
# --------------------------------------------------------------------------

# Inbound types that authenticate users; presence is checked, never values.
SINGBOX_AUTH_TYPES = {
    "vless", "vmess", "trojan", "hysteria2", "tuic", "shadowtls",
    "shadowsocks", "anytls",
}


def check_singbox(report: Report, path: Path, cert_paths: list) -> None:
    section = "sing-box"
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
        cfg = json.loads(strip_json_comments(raw))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot parse sing-box config {path}: {exc}") from exc
    report.checked.append(f"singbox: {path}")

    # --- logging / zero-log ---
    log = cfg.get("log") or {}
    if log.get("disabled") is True:
        report.add(section, PASS, "Logging disabled (zero-log)",
                   "log.disabled is true.")
    else:
        level = str(log.get("level") or "").lower()
        detail = ("access logging can record client IPs and destinations."
                  + (f" Current level: {level}." if level else
                     " No log section means sing-box logs at the default level."))
        report.add(section, WARN, "Logging appears enabled", detail,
                   'Set "log": {"disabled": true} if you do not need logs.')

    inbounds = cfg.get("inbounds") or []
    if not inbounds:
        report.add(section, INFO, "No inbounds found",
                   "Nothing to audit in this sing-box config.")
        return

    for idx, ib in enumerate(inbounds, 1):
        if not isinstance(ib, dict):
            continue
        ib_type = str(ib.get("type") or "unknown").lower()
        tag = ib.get("tag")
        label = f"Inbound '{tag}'" if tag else f"Inbound #{idx}"
        label += f" ({ib_type}"
        if ib.get("listen_port"):
            label += f", port {ib['listen_port']}"
        label += ")"

        # --- users/clients presence (never print UUIDs/passwords) ---
        if ib_type in SINGBOX_AUTH_TYPES:
            users = ib.get("users") or ib.get("clients") or []
            if users:
                report.add(section, PASS, f"{label}: users configured",
                           f"{len(users)} user(s) present "
                           "(credentials not printed).")
            elif ib_type == "shadowsocks" and ib.get("password"):
                report.add(section, PASS, f"{label}: password configured",
                           "Inbound password present (value not printed).")
            else:
                report.add(section, WARN, f"{label}: no users configured",
                           "No users/clients listed for an authenticated "
                           "inbound type; check this is intentional.",
                           "Add at least one user with a strong credential.")

        tls = ib.get("tls") or {}
        reality = tls.get("reality") or {}

        # --- REALITY handshake target ---
        if reality.get("enabled"):
            handshake = reality.get("handshake") or {}
            server = handshake.get("server") or ""
            if not server:
                report.add(section, WARN,
                           f"{label}: no reality handshake.server set",
                           "Without a handshake target, fallback behaviour "
                           "is undefined.",
                           "Point handshake.server at a local decoy, "
                           "e.g. 127.0.0.1 (steal-self).")
            else:
                host = host_of(str(server)).lower()
                check_fallback_host(report, section, label, host,
                                    "handshake.server")
            if reality.get("private_key"):
                report.add(section, PASS,
                           f"{label}: reality private_key configured",
                           "Private key present (value not printed).")
            else:
                report.add(section, FAIL,
                           f"{label}: reality private_key missing",
                           "REALITY is enabled but no private_key is set; "
                           "the inbound cannot authenticate clients.",
                           "Generate a keypair (sing-box generate "
                           "reality-keypair) and set private_key.")
            short_ids = reality.get("short_id")
            if short_ids:
                count = len(short_ids) if isinstance(short_ids, list) else 1
                report.add(section, PASS,
                           f"{label}: reality short_id configured",
                           f"{count} short_id(s) present (values not printed).")
            else:
                report.add(section, WARN,
                           f"{label}: reality short_id missing/empty",
                           "An empty short_id weakens client authentication.",
                           "Generate at least one random short_id "
                           "(openssl rand -hex 8).")
            if tls.get("server_name"):
                report.add(section, PASS,
                           f"{label}: tls server_name configured",
                           "Server name present (value not printed).")
            else:
                report.add(section, WARN,
                           f"{label}: tls server_name missing",
                           "Clients need a server_name that matches the "
                           "handshake target/decoy.",
                           "Set tls.server_name to your decoy domain.")

        # --- Hysteria2 inbound TLS ---
        if ib_type == "hysteria2":
            if tls.get("enabled"):
                report.add(section, PASS, f"{label}: TLS enabled",
                           "Hysteria2 inbound has TLS enabled.")
            else:
                report.add(section, FAIL, f"{label}: TLS not enabled",
                           "Hysteria2 requires TLS; without it clients "
                           "cannot verify the server (and sing-box may "
                           "refuse to start the inbound).",
                           "Enable tls with a valid certificate.")
            for key in ("certificate_path", "key_path"):
                cert_file = tls.get(key)
                if cert_file:
                    exists = Path(str(cert_file)).exists()
                    report.add(section, PASS if exists else WARN,
                               f"{label}: TLS {key} "
                               f"{'exists' if exists else 'not found'}",
                               str(cert_file),
                               "" if exists else "Check the path and that "
                               "cert renewal copies the new files here.")
                    if key == "certificate_path" and exists:
                        cert_paths.append(Path(str(cert_file)))


# --------------------------------------------------------------------------
# Hysteria2 checks (line-based YAML, no yaml library)
# --------------------------------------------------------------------------

def _yaml_top_sections(lines):
    """Yield (section_name, [(indent, key, value), ...]) for top-level keys."""
    sections, current = {}, None
    for raw in lines:
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        item = re.match(r"^\s*-\s+(.*)$", line)
        if item and current is not None and indent > 0:
            sections[current].append(
                (indent, "-", item.group(1).strip().strip("'\"")))
            continue
        m = re.match(r"^\s*([\w-]+)\s*:\s*(.*)$", line)
        if not m:
            continue
        key, value = m.group(1), m.group(2).strip().strip("'\"")
        if indent == 0:
            current = key
            sections.setdefault(current, [])
            if value:
                sections[current].append((indent, key, value))
        elif current is not None:
            sections[current].append((indent, key, value))
    return sections


def check_hysteria(report: Report, path: Path, cert_paths: list) -> None:
    section = "Hysteria2"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"cannot read Hysteria2 config {path}: {exc}") from exc
    report.checked.append(f"hysteria: {path}")
    sections = _yaml_top_sections(text.splitlines())

    listen = dict((k, v) for _, k, v in sections.get("listen", []))
    if "listen" in sections:
        val = listen.get("listen", "")
        report.add(section, INFO, "Listen configured",
                   f"listen: {val or '(see config)'}")
    else:
        report.add(section, WARN, "No listen setting found",
                   "Hysteria2 will use its default listen address.",
                   "Set listen explicitly, e.g. listen: :8443")

    # auth: presence only — never print the password.
    auth_entries = sections.get("auth", [])
    auth_keys = {k for _, k, _ in auth_entries}
    if "auth" in sections and auth_keys:
        report.add(section, PASS, "Authentication configured",
                   "auth section present (secret not printed).")
    else:
        report.add(section, FAIL, "No authentication configured",
                   "Anyone who finds the port could use this node.",
                   "Add an auth section (type: password) with a strong password.")

    # ACME mode: Hysteria2 obtains/renews the certificate itself, so
    # there are no tls cert/key paths to check.
    acme_entries = sections.get("acme", [])
    if "acme" in sections and "tls" not in sections:
        domains_present = any(
            (k == "domains" and v) or k == "-" for _, k, v in acme_entries)
        email_present = any(k == "email" and v for _, k, v in acme_entries)
        if domains_present:
            report.add(section, PASS, "ACME domains configured",
                       "acme.domains present (values not printed).")
        else:
            report.add(section, WARN, "ACME domains missing",
                       "ACME mode needs at least one domain to issue a "
                       "certificate for.",
                       "Set acme.domains to your node's domain.")
        if email_present:
            report.add(section, PASS, "ACME email configured",
                       "acme.email present (value not printed).")
        else:
            report.add(section, WARN, "ACME email missing",
                       "Let's Encrypt expiry/problem notices go to "
                       "acme.email; without it you may miss failures.",
                       "Set acme.email to an address you read.")
        report.add(section, INFO, "Certificate managed by ACME",
                   "Hysteria2 obtains and renews the certificate via "
                   "ACME, so expiry cannot be checked from the config "
                   "alone. Make sure ports 80/443 reach this server for "
                   "the challenge, or renewal will silently fail.")

    tls_entries = {k: v for _, k, v in sections.get("tls", [])}
    if "tls" in sections:
        for key in ("cert", "key"):
            p = tls_entries.get(key)
            if p:
                exists = Path(p).exists()
                report.add(section, PASS if exists else WARN,
                           f"TLS {key} path {'exists' if exists else 'not found'}",
                           p,
                           "" if exists else "Check the path and that cert renewal "
                           "copies the new files here.")
                if key == "cert" and exists:
                    cert_paths.append(Path(p))
    elif "acme" not in sections:
        report.add(section, WARN, "No tls section found",
                   "Without a real certificate, clients cannot verify the server.",
                   "Configure tls.cert / tls.key with a valid certificate, "
                   "or use ACME mode (acme.domains + acme.email).")

    if "masquerade" in sections:
        report.add(section, PASS, "Masquerade configured",
                   "Unauthenticated probes get a decoy response.")
    else:
        report.add(section, WARN, "No masquerade configured",
                   "Probes may fingerprint this as a Hysteria2 server.",
                   "Add a masquerade section (file or proxy type).")

    if "obfs" in sections:
        obfs_type = {k: v for _, k, v in sections["obfs"]}.get("type", "")
        report.add(section, INFO, "Obfuscation configured",
                   f"obfs type: {obfs_type or '(see config)'} (password not printed).")


# --------------------------------------------------------------------------
# Certificate expiry
# --------------------------------------------------------------------------

def check_cert(report: Report, path: Path) -> None:
    section = "Certificates"
    if not path.exists():
        report.add(section, WARN, f"Certificate not found: {path}")
        return
    report.checked.append(f"cert: {path}")
    if not shutil.which("openssl"):
        report.add(section, INFO, f"Cannot check expiry of {path}",
                   "openssl not available; check expiry manually.")
        return
    out = run_quiet(["openssl", "x509", "-enddate", "-noout", "-in", str(path)])
    if not out or "=" not in out:
        report.add(section, WARN, f"Could not parse certificate {path}",
                   "openssl x509 failed; is this a PEM certificate?")
        return
    date_str = out.strip().split("=", 1)[1].strip()
    try:
        expiry = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc)
    except ValueError:
        report.add(section, INFO, f"Certificate {path} expiry: {date_str}",
                   "Could not parse the date automatically.")
        return
    days = (expiry - datetime.now(timezone.utc)).days
    if days < 0:
        report.add(section, FAIL, f"Certificate expired: {path}",
                   f"Expired {-days} day(s) ago ({expiry.date()}).",
                   "Renew the certificate and restart/reload the service.")
    elif days < 30:
        report.add(section, WARN, f"Certificate expires soon: {path}",
                   f"{days} day(s) left (expires {expiry.date()}).",
                   "Check that automatic renewal (certbot timer + deploy hook) works.")
    else:
        report.add(section, PASS, f"Certificate valid: {path}",
                   f"{days} day(s) left (expires {expiry.date()}).")


# --------------------------------------------------------------------------
# File permission check (subscription / static files served by nginx)
# --------------------------------------------------------------------------

def check_file_perm(report: Report, path: Path) -> None:
    section = "File permissions"
    if not path.exists():
        report.add(section, WARN, f"File not found: {path}")
        return
    report.checked.append(f"file-perm: {path}")
    mode = stat.S_IMODE(path.stat().st_mode)
    mode_str = oct(mode)[2:]
    if mode & 0o002:
        report.add(section, FAIL, f"{path} is world-writable ({mode_str})",
                   "Anyone on the system can modify this file.",
                   f"chmod 644 {path}")
    elif mode == 0o644:
        report.add(section, PASS, f"{path} mode 644",
                   "Readable by nginx, not writable by others.")
    elif mode in (0o640, 0o600):
        report.add(section, WARN, f"{path} mode {mode_str}",
                   "If nginx serves this file as a different user, requests "
                   "will fail with 403. This bites subscription files uploaded "
                   "with restrictive default modes.",
                   f"chmod 644 {path}  (if it is meant to be web-served)")
    else:
        report.add(section, INFO, f"{path} mode {mode_str}")


# --------------------------------------------------------------------------
# Host checks
# --------------------------------------------------------------------------

def check_host(report: Report) -> None:
    section = "Host"
    if platform.system() != "Linux":
        report.add(section, INFO, "Host checks skipped",
                   f"Not running on Linux ({platform.system()}).")
        return

    # fail2ban
    jail_local = Path("/etc/fail2ban/jail.local")
    active = run_quiet(["systemctl", "is-active", "fail2ban"])
    if active and active.strip() == "active":
        report.add(section, PASS, "fail2ban service active")
    elif shutil.which("fail2ban-client") or jail_local.exists():
        report.add(section, WARN, "fail2ban installed but not confirmed active",
                   "systemctl did not report it active (or no systemd).",
                   "Check: systemctl status fail2ban")
    else:
        report.add(section, WARN, "fail2ban not detected",
                   "SSH brute-force attempts will not be throttled.",
                   "Install fail2ban and enable the sshd jail.")
    if jail_local.exists():
        try:
            text = jail_local.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        bantime = re.search(r"^\s*bantime\s*=\s*(\S+)", text, re.M)
        maxretry = re.search(r"^\s*maxretry\s*=\s*(\S+)", text, re.M)
        if "[sshd]" in text:
            detail = "sshd jail present in jail.local"
            if bantime:
                detail += f", bantime={bantime.group(1)}"
            if maxretry:
                detail += f", maxretry={maxretry.group(1)}"
            report.add(section, PASS, "fail2ban sshd jail configured", detail + ".")
        else:
            report.add(section, WARN, "No [sshd] jail in jail.local",
                       "fail2ban may not be protecting SSH.",
                       "Add an [sshd] section with enabled = true.")
    else:
        report.add(section, INFO, "No /etc/fail2ban/jail.local",
                   "Skipped jail detail check.")

    # BBR + fq
    def proc_value(p):
        try:
            return Path(p).read_text().strip()
        except OSError:
            return None

    cc = proc_value("/proc/sys/net/ipv4/tcp_congestion_control")
    qdisc = proc_value("/proc/sys/net/core/default_qdisc")
    if cc is None:
        report.add(section, INFO, "Congestion control check skipped",
                   "Cannot read /proc/sys/net/ipv4/tcp_congestion_control.")
    elif cc == "bbr":
        report.add(section, PASS, "BBR congestion control enabled",
                   f"default_qdisc={qdisc or 'unknown'}"
                   + (" (fq, as recommended with BBR)." if qdisc == "fq" else "."))
        if qdisc and qdisc != "fq":
            report.add(section, WARN, "default_qdisc is not fq",
                       f"default_qdisc={qdisc}; BBR works best with fq pacing.",
                       "sysctl net.core.default_qdisc=fq")
    else:
        report.add(section, INFO, f"Congestion control is {cc}, not BBR",
                   "BBR usually improves throughput on lossy long-distance links.",
                   "Consider enabling BBR + fq if your kernel supports it.")

    # UFW
    if shutil.which("ufw"):
        out = run_quiet(["ufw", "status"])
        if out is None:
            report.add(section, INFO, "UFW status check skipped",
                       "ufw status failed (often needs root).")
        elif "Status: active" in out:
            rules = [ln for ln in out.splitlines() if "ALLOW" in ln or "LIMIT" in ln]
            report.add(section, PASS, "UFW active",
                       f"{len(rules)} allow/limit rule(s) listed.")
        else:
            report.add(section, WARN, "UFW installed but inactive",
                       "No host firewall filtering.",
                       "Enable UFW with only the ports you intend to expose.")
    else:
        report.add(section, INFO, "UFW not installed",
                   "Skipped firewall check (another firewall may be in use).")

    # Listening sockets summary (counts only — no addresses printed)
    if shutil.which("ss"):
        out = run_quiet(["ss", "-tuln"])
        if out:
            tcp = sum(1 for ln in out.splitlines() if ln.startswith("tcp"))
            udp = sum(1 for ln in out.splitlines() if ln.startswith("udp"))
            report.add(section, INFO, "Listening sockets",
                       f"{tcp} TCP, {udp} UDP listener(s). "
                       "Review with: ss -tulnp")
        else:
            report.add(section, INFO, "Listening socket check skipped",
                       "ss produced no output.")
    else:
        report.add(section, INFO, "ss not available",
                   "Skipped listening socket summary.")


# --------------------------------------------------------------------------
# mihomo / Clash client config checks
# --------------------------------------------------------------------------

def _parse_clash_proxies(text: str):
    """Split the top-level `proxies:` list into per-proxy line blocks.

    Returns a list of dicts with the proxy name and its (indent, key, value)
    entries. Values of secret keys are kept out of any report by callers.
    """
    proxies, in_proxies, current, dash_indent = [], False, None, None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            in_proxies = line.startswith("proxies:")
            current = None
            continue
        if not in_proxies:
            continue
        dash = re.match(r"^(\s*)-\s+(.*)$", line)
        if dash and (dash_indent is None or len(dash.group(1)) <= dash_indent):
            dash_indent = len(dash.group(1))
            current = {"entries": []}
            proxies.append(current)
            rest = dash.group(2)
            m = re.match(r"([\w-]+)\s*:\s*(.*)$", rest)
            if m:
                current["entries"].append(
                    (dash_indent + 2, m.group(1), m.group(2).strip().strip("'\"")))
            continue
        if current is not None:
            m = re.match(r"^\s*([\w-]+)\s*:\s*(.*)$", line)
            if m:
                current["entries"].append(
                    (indent, m.group(1), m.group(2).strip().strip("'\"")))
    return proxies


def check_clash(report: Report, path: Path) -> None:
    section = "mihomo/Clash client"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"cannot read Clash config {path}: {exc}") from exc
    report.checked.append(f"clash: {path}")

    proxies = _parse_clash_proxies(text)
    vless = []
    for p in proxies:
        entries = p["entries"]
        kv = {}
        for indent, key, value in entries:
            kv.setdefault(key, []).append((indent, value))
        if (kv.get("type", [(0, "")])[0][1].lower() == "vless"):
            name = kv.get("name", [(0, "(unnamed)")])[0][1]
            vless.append((name, entries, kv))

    if not vless:
        report.add(section, INFO, "No VLESS proxies found",
                   "Nothing to check for REALITY/MLKEM768 placement.")
        return

    for name, entries, kv in vless:
        label = f"VLESS proxy '{name}'"
        reality = kv.get("reality-opts")
        if reality:
            reality_indent = reality[0][0]
            support = kv.get("support-x25519mlkem768", [])
            inside = [(i, v) for i, v in support if i > reality_indent]
            outside = [(i, v) for i, v in support if i <= reality_indent]
            if outside:
                report.add(section, FAIL,
                           f"{label}: support-x25519mlkem768 is outside reality-opts",
                           "mihomo only reads this flag inside reality-opts; at "
                           "proxy top level it is silently ignored, so the client "
                           "will not send the X25519MLKEM768 key share that "
                           "Xray 26.7.11+ servers require — connections fail.",
                           "Move 'support-x25519mlkem768: true' under reality-opts.")
            elif inside and inside[0][1].lower() == "true":
                report.add(section, PASS,
                           f"{label}: MLKEM768 support correctly placed",
                           "support-x25519mlkem768: true inside reality-opts.")
            elif inside:
                report.add(section, WARN,
                           f"{label}: MLKEM768 support disabled",
                           "support-x25519mlkem768 is inside reality-opts but "
                           "not true; Xray 26.7.11+ servers require the "
                           "X25519MLKEM768 key share.",
                           "Set it to true inside reality-opts.")
            else:
                report.add(section, WARN,
                           f"{label}: MLKEM768 support not set",
                           "Xray 26.7.11+ REALITY servers require the "
                           "X25519MLKEM768 key share; without this flag mihomo "
                           "may fail to connect.",
                           "Add 'support-x25519mlkem768: true' inside reality-opts.")

        udp = kv.get("udp", [(0, "")])[0][1].lower()
        if udp == "true":
            report.add(section, PASS, f"{label}: udp enabled")
        else:
            report.add(section, WARN, f"{label}: udp not enabled",
                       "UDP traffic (DNS, QUIC, games, calls) will not be forwarded.",
                       "Add 'udp: true' to the proxy.")
        encoding = kv.get("packet-encoding", [(0, "")])[0][1].lower()
        if encoding == "xudp":
            report.add(section, PASS, f"{label}: packet-encoding xudp",
                       "UDP is encapsulated via Xray's XUDP encoding.")
        else:
            report.add(section, WARN, f"{label}: packet-encoding is not xudp",
                       "Vision's outer layer is TCP; inner UDP needs XUDP "
                       "encapsulation to be forwarded reliably.",
                       "Add 'packet-encoding: xudp' to the proxy.")


# --------------------------------------------------------------------------
# CLI / reporting
# --------------------------------------------------------------------------

def render_text(report: Report) -> str:
    lines = [f"reality-doctor {__version__} — read-only audit", ""]
    if report.checked:
        lines.append("Checked:")
        lines += [f"  - {c}" for c in report.checked]
        lines.append("")
    current = None
    for r in report.results:
        if r.section != current:
            current = r.section
            lines.append(f"[{current}]")
        lines.append(f"  {r.status:<4} {r.title}")
        if r.detail:
            lines.append(f"       {r.detail}")
        if r.fix:
            lines.append(f"       Fix: {r.fix}")
    c = report.counts()
    lines += ["", f"Summary: {c[PASS]} pass, {c[WARN]} warn, "
                  f"{c[FAIL]} fail, {c[INFO]} info"]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps({
        "tool": "reality-doctor",
        "version": __version__,
        "checked": report.checked,
        "summary": report.counts(),
        "results": [asdict(r) for r in report.results],
    }, indent=2, ensure_ascii=False)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="reality-doctor",
        description="Read-only security audit for self-hosted Xray "
                    "and sing-box (VLESS+REALITY) and Hysteria2 nodes, plus a "
                    "mihomo/Clash client config checker. Never modifies "
                    "anything and never prints secrets.")
    parser.add_argument("--xray", metavar="PATH", help="Xray JSON config")
    parser.add_argument("--singbox", metavar="PATH", help="sing-box JSON config")
    parser.add_argument("--hysteria", metavar="PATH", help="Hysteria2 YAML config")
    parser.add_argument("--clash", metavar="PATH", help="mihomo/Clash YAML config")
    parser.add_argument("--cert", metavar="PATH", action="append", default=[],
                        help="TLS certificate file to check (repeatable)")
    parser.add_argument("--file-perm", metavar="PATH", action="append", default=[],
                        help="web-served file whose permissions to check (repeatable)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--no-host-checks", action="store_true",
                        help="skip fail2ban/BBR/UFW/socket host checks")
    parser.add_argument("--version", action="version",
                        version=f"reality-doctor {__version__}")
    args = parser.parse_args(argv)

    report = Report()
    cert_paths = [Path(p) for p in args.cert]

    xray_path = Path(args.xray) if args.xray else None
    singbox_path = Path(args.singbox) if args.singbox else None
    hysteria_path = Path(args.hysteria) if args.hysteria else None
    if not (args.xray or args.singbox or args.hysteria or args.clash):
        # Auto-detect common server config locations.
        for candidate in DEFAULT_XRAY_PATHS:
            if Path(candidate).exists():
                xray_path = Path(candidate)
                break
        for candidate in DEFAULT_SINGBOX_PATHS:
            if Path(candidate).exists():
                singbox_path = Path(candidate)
                break
        for candidate in DEFAULT_HYSTERIA_PATHS:
            if Path(candidate).exists():
                hysteria_path = Path(candidate)
                break
        if (xray_path is None and singbox_path is None
                and hysteria_path is None and not args.json):
            print("No config arguments given and no default config found in "
                  f"{', '.join(DEFAULT_XRAY_PATHS + DEFAULT_SINGBOX_PATHS + DEFAULT_HYSTERIA_PATHS)}.\n"
                  "Pass --xray/--singbox/--hysteria/--clash explicitly.",
                  file=sys.stderr)

    try:
        if xray_path:
            if not xray_path.exists():
                print(f"error: Xray config not found: {xray_path}", file=sys.stderr)
                return 2
            check_xray(report, xray_path)
        if singbox_path:
            if not singbox_path.exists():
                print(f"error: sing-box config not found: {singbox_path}",
                      file=sys.stderr)
                return 2
            check_singbox(report, singbox_path, cert_paths)
        if hysteria_path:
            if not hysteria_path.exists():
                print(f"error: Hysteria2 config not found: {hysteria_path}",
                      file=sys.stderr)
                return 2
            check_hysteria(report, hysteria_path, cert_paths)
        if args.clash:
            clash_path = Path(args.clash)
            if not clash_path.exists():
                print(f"error: Clash config not found: {clash_path}", file=sys.stderr)
                return 2
            check_clash(report, clash_path)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    for cert in dict.fromkeys(cert_paths):  # de-duplicate, keep order
        check_cert(report, cert)
    for fp in args.file_perm:
        check_file_perm(report, Path(fp))
    if not args.no_host_checks:
        check_host(report)

    print(render_json(report) if args.json else render_text(report))
    return 1 if report.has_fail else 0


if __name__ == "__main__":
    sys.exit(main())
