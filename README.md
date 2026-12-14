# reality-doctor

**A read-only security audit for self-hosted Xray and sing-box
(VLESS+REALITY) and Hysteria2 nodes — one Python file, standard library
only, works offline, never prints your secrets.**

## Why

Two failure classes keep biting people who self-host proxy nodes:

1. **REALITY fallback-relay abuse.** Unauthenticated connections to a
   REALITY inbound are forwarded to the configured `dest`/`target`. If
   that target is a popular site or a big shared CDN (Microsoft, Apple,
   Cloudflare, Akamai, …), anyone who finds your port can use your
   server as a relay to that target and burn your bandwidth — no UUID,
   no key, and panel traffic stats may not even show it. The safe setup
   is *steal-self*: point `dest` at your own local decoy
   (e.g. `127.0.0.1:8443`). reality-doctor checks which one you have —
   for Xray (`dest`) and for sing-box (`tls.reality.handshake.server`)
   alike. It also flags Xray `xver` (PROXY protocol) pointed at a
   non-local dest.

2. **MLKEM768 client breakage.** Xray 26.7.11+ REALITY servers require
   the X25519MLKEM768 key share. In mihomo/Clash configs,
   `support-x25519mlkem768: true` only works **inside** `reality-opts`;
   placed at proxy top level it is silently ignored and connections just
   fail. reality-doctor catches the misplacement, plus missing
   `udp: true` / `packet-encoding: xudp` on VLESS nodes.

It also checks zero-log settings, sing-box inbound users and Hysteria2
TLS, Hysteria2 auth/masquerade/TLS paths (including ACME mode),
certificate expiry, subscription-file permissions (the classic
"uploaded as 640, nginx returns 403"), fail2ban, BBR/fq, UFW, and
listening sockets.

## Quick start

One file, no dependencies (Python 3.9+):

```bash
curl -O https://raw.githubusercontent.com/hujihan/reality-doctor/main/reality_doctor.py
python3 reality_doctor.py            # auto-detects common config paths
```

Or point it at configs explicitly:

```bash
python3 reality_doctor.py \
  --xray /usr/local/etc/xray/config.json \
  --singbox /etc/sing-box/config.json \
  --hysteria /etc/hysteria/config.yaml \
  --clash ~/.config/mihomo/config.yaml \
  --file-perm /var/www/subs/miku.yaml
```

Options: `--cert PATH` (repeatable), `--file-perm PATH` (repeatable),
`--json` for machine-readable output, `--no-host-checks` to skip
fail2ban/BBR/UFW/socket checks, `--version`.

Exit codes: `0` = no FAIL, `1` = at least one FAIL, `2` = usage/file
error — so it drops into cron or CI as a guard.

## Example output

Real output from running it against this repo's test fixtures
(a deliberately misconfigured Xray + mihomo config):

```text
$ python3 reality_doctor.py --xray tests/fixtures/xray-external-dest.json \
    --hysteria tests/fixtures/hysteria.yaml \
    --clash tests/fixtures/clash-bad-mlkem.yaml --no-host-checks
reality-doctor 0.2.0 — read-only audit

Checked:
  - xray: tests/fixtures/xray-external-dest.json
  - hysteria: tests/fixtures/hysteria.yaml
  - clash: tests/fixtures/clash-bad-mlkem.yaml

[Xray]
  WARN Logging appears enabled
       access/error logging can record client IPs and destinations.
       Fix: Set "log": {"access": "none", "error": "none", "loglevel": "none"} if you do not need logs.
  FAIL REALITY inbound #1 (port 443): dest is a big CDN/popular site
       dest host www.microsoft.com. Unauthenticated REALITY connections are forwarded to the target, so anyone who finds this port can use your server as a relay to that site and burn your bandwidth — no UUID or key needed, and panel stats may not show the fallback traffic.
       Fix: Switch to steal-self: run a local decoy (e.g. nginx on 127.0.0.1:8443) and set dest to it.
  ...
[mihomo/Clash client]
  FAIL VLESS proxy 'LA-Reality': support-x25519mlkem768 is outside reality-opts
       mihomo only reads this flag inside reality-opts; at proxy top level it is silently ignored, so the client will not send the X25519MLKEM768 key share that Xray 26.7.11+ servers require — connections fail.
       Fix: Move 'support-x25519mlkem768: true' under reality-opts.
  WARN VLESS proxy 'LA-Reality': udp not enabled
  WARN VLESS proxy 'LA-Reality': packet-encoding is not xudp

Summary: 4 pass, 8 warn, 2 fail, 4 info
```

## Checks

| Area | Check | Result |
| --- | --- | --- |
| Xray | REALITY `dest` is local (steal-self) | PASS |
| Xray | REALITY `dest` is a big CDN / popular site | FAIL (fallback-relay abuse) |
| Xray | REALITY `dest` is another external host | WARN |
| Xray | `limitFallbackUpload/Download` unset | INFO (fingerprint tradeoff noted) |
| Xray | access/error logging enabled | WARN (zero-log recommended) |
| Xray | `serverNames` / `shortIds` missing | WARN (values never printed) |
| Xray | `xver` > 0 with a non-local `dest` | WARN (PROXY protocol to an external host); INFO if steal-self |
| sing-box | REALITY `handshake.server` is local (steal-self) | PASS |
| sing-box | REALITY `handshake.server` is a big CDN / popular site | FAIL (fallback-relay abuse) |
| sing-box | REALITY `handshake.server` is another external host | WARN |
| sing-box | logging not disabled | WARN (zero-log recommended) |
| sing-box | authenticated inbound with no users | WARN (credentials never printed) |
| sing-box | REALITY `private_key` missing | FAIL (value never printed) |
| sing-box | Hysteria2 inbound TLS not enabled | FAIL |
| Hysteria2 | no `auth` section | FAIL |
| Hysteria2 | TLS cert/key path missing | WARN |
| Hysteria2 | ACME mode: domains/email missing | WARN (email never printed); expiry INFO (managed by ACME) |
| Hysteria2 | no masquerade | WARN |
| Certificates | expired / <30 days left | FAIL / WARN |
| Files | web-served file mode 640/600 | WARN (nginx 403 risk); 644 PASS |
| Host | fail2ban inactive / no sshd jail | WARN |
| Host | BBR + fq | PASS/INFO |
| Host | UFW inactive | WARN |
| mihomo | `support-x25519mlkem768` outside `reality-opts` | FAIL |
| mihomo | MLKEM768 flag missing on REALITY proxy | WARN |
| mihomo | VLESS without `udp: true` / `packet-encoding: xudp` | WARN |

## Safety guarantees

- **Read-only.** It opens config files and runs read-only system queries
  (`systemctl is-active`, `ufw status`, `ss -tuln`, `openssl x509`).
  It never writes, restarts, or reconfigures anything.
- **Secrets are never printed.** Passwords, private keys, UUIDs,
  shortIds and public keys are checked for presence only.
- **Standard library only, offline.** No pip installs, no network calls.
  Audit the single file before you run it — that is the point.
- Host checks degrade gracefully: no systemd, no root, not Linux →
  `INFO skipped`, not a crash.

## Development

```bash
python3 -m unittest discover -s tests
```

Fixtures in `tests/fixtures/` are fully sanitized (example.com,
203.0.113.x, fake UUIDs/keys). Please keep it that way in contributions —
never commit a real config.

## Roadmap

- Optional `--fix` dry-run diffs (still never writes without confirmation)
- Panel config auto-detection (3x-ui, sing-box panels)
- More client checks (sing-box client outbounds)

## 中文说明

reality-doctor 是一个只读的安全体检工具，面向自建 Xray、sing-box
（VLESS+REALITY）和 Hysteria2 节点，外加 mihomo/Clash 客户端配置检查。
单文件、仅用 Python 标准库、离线运行、不改任何配置、不打印密码/私钥/UUID。

它主要防两个坑：一是 REALITY 的 `dest`（sing-box 里是
`tls.reality.handshake.server`）指向大厂 CDN/热门站点时，未认证
连接会被转发过去，别人能拿你的服务器当跳板烧流量（steal-self 指向本机
诱饵站才是安全的），顺带查 Xray `xver` 指向外部 dest 的情况；二是
mihomo 里 `support-x25519mlkem768: true` 必须
写在 `reality-opts` 里面，写在代理顶层会被静默忽略，导致连不上
Xray 26.7.11+ 的服务端。另外还查零日志、sing-box 入站用户与
Hysteria2 入站 TLS、Hysteria2 认证/伪装/证书路径（含 ACME 模式）、
证书到期、订阅文件权限（640 导致 nginx 403）、fail2ban、BBR、UFW。

用法：`python3 reality_doctor.py` 自动探测常见配置路径，或用
`--xray/--singbox/--hysteria/--clash` 指定。退出码 0 无 FAIL、1 有
FAIL、2 参数/文件错误，可放进 cron 做守卫。

## License

MIT — see [LICENSE](LICENSE).
