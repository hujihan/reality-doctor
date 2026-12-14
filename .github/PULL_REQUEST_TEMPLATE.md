## What this changes

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] Still read-only: no writes, no restarts, no network calls
- [ ] No secrets printed (passwords, private keys, UUIDs, shortIds are
      presence-only)
- [ ] Standard library only, single file
- [ ] Tests added/updated and `python3 -m unittest discover -s tests` passes
- [ ] Fixtures are fully sanitized (example.com, 203.0.113.x, fake
      UUIDs/keys) — no real configs, domains, or IPs
- [ ] README checks table updated if a check was added/changed
