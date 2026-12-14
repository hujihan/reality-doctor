# Security policy

reality-doctor is a read-only audit tool: it reads config files and runs
read-only system queries, works offline, uses only the Python standard
library, and never prints secrets (passwords, private keys, UUIDs,
shortIds, tokens).

## Reporting a vulnerability

If you find a way this tool could leak a secret, modify a system, or
report a dangerous configuration as safe, please open a GitHub issue
with a sanitized reproduction (example.com / 203.0.113.x / fake
credentials only), or contact the maintainer privately if the issue
itself would expose real credentials.

Please do not include real server IPs, domains, UUIDs, keys, or
passwords in reports.

## Scope notes

- A `PASS` means "this specific check found nothing wrong", not "this
  server is secure". reality-doctor does not probe your server from the
  network and cannot see provider-side or client-side problems.
- Host checks shell out to `systemctl`, `ufw`, `ss`, and `openssl` with
  fixed arguments; config file contents are never passed to a shell.
