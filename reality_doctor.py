#!/usr/bin/env python3
"""reality-doctor — read-only security audit for self-hosted Xray/Hysteria2 nodes.

Single file, Python 3 standard library only, works offline, never modifies
anything, and never prints secrets (passwords, private keys, UUIDs).

Usage:
    python3 reality_doctor.py [--xray PATH] [--hysteria PATH]
                              [--clash PATH] [--cert PATH ...]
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

__version__ = "0.1.0"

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
        if not dest:
            report.add(section, WARN, f"{label}: no dest/target set",
                       "Without a dest, fallback behaviour is undefined.",
                       "Point dest at a local decoy, e.g. 127.0.0.1:8443 (steal-self).")
        else:
            host = host_of(str(dest)).lower()
            if host in LOCAL_HOSTS:
                report.add(section, PASS, f"{label}: dest is local (steal-self)",
                           f"dest host {host} — unauthenticated connections fall back "
                           "to your own decoy, so there is nothing external to relay.")
            elif any(m in host for m in BIG_TARGET_MARKERS):
                report.add(section, FAIL, f"{label}: dest is a big CDN/popular site",
                           f"dest host {host}. Unauthenticated REALITY connections are "
                           "forwarded to the target, so anyone who finds this port can "
                           "use your server as a relay to that site and burn your "
                           "bandwidth — no UUID or key needed, and panel stats may "
                           "not show the fallback traffic.",
                           "Switch to steal-self: run a local decoy (e.g. nginx on "
                           "127.0.0.1:8443) and set dest to it.")
            else:
                report.add(section, WARN, f"{label}: dest is an external host",
                           f"dest host {host}. Unauthenticated connections fall back "
                           "to that host through your server; if it is popular or "
                           "shared, third parties can relay traffic through you.",
                           "Prefer steal-self (dest 127.0.0.1:<decoy-port>) unless "
                           "you have a specific reason not to.")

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
    else:
        report.add(section, WARN, "No tls section found",
                   "Without a real certificate, clients cannot verify the server.",
                   "Configure tls.cert / tls.key with a valid certificate.")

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
                    "(VLESS+REALITY) and Hysteria2 nodes, plus a "
                    "mihomo/Clash client config checker. Never modifies "
                    "anything and never prints secrets.")
    parser.add_argument("--xray", metavar="PATH", help="Xray JSON config")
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
    hysteria_path = Path(args.hysteria) if args.hysteria else None
    if not (args.xray or args.hysteria or args.clash):
        # Auto-detect common server config locations.
        for candidate in DEFAULT_XRAY_PATHS:
            if Path(candidate).exists():
                xray_path = Path(candidate)
                break
        for candidate in DEFAULT_HYSTERIA_PATHS:
            if Path(candidate).exists():
                hysteria_path = Path(candidate)
                break
        if xray_path is None and hysteria_path is None and not args.json:
            print("No config arguments given and no default config found in "
                  f"{', '.join(DEFAULT_XRAY_PATHS + DEFAULT_HYSTERIA_PATHS)}.\n"
                  "Pass --xray/--hysteria/--clash explicitly.", file=sys.stderr)

    try:
        if xray_path:
            if not xray_path.exists():
                print(f"error: Xray config not found: {xray_path}", file=sys.stderr)
                return 2
            check_xray(report, xray_path)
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
