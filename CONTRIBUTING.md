# Contributing

Thanks for helping improve reality-doctor.

## Ground rules

- **Standard library only.** The whole point is one file anyone can audit
  and run with `curl` + `python3`. No pip dependencies, no network calls.
- **Read-only forever.** Checks may read files and run read-only system
  queries. Nothing may modify configs, restart services, or write files.
- **Never print secrets.** Passwords, private keys, UUIDs, shortIds and
  tokens are checked for presence only. If a check needs a value to
  decide, decide without echoing it.
- **Sanitized fixtures only.** Test configs must use example.com,
  203.0.113.x, and clearly fake UUIDs/keys. Never commit a real config,
  a real IP/domain, or a real credential — even in an issue or PR
  description.

## Adding a check

1. Implement it in `reality_doctor.py` as a `check_*` function that adds
   `PASS`/`WARN`/`FAIL`/`INFO` results with a short explanation and,
   where useful, a fix hint.
2. Degrade gracefully: missing tools, no permission, non-Linux → `INFO`
   "skipped", not a traceback.
3. Add a sanitized fixture under `tests/fixtures/` and a test in
   `tests/test_reality_doctor.py`.
4. Run the tests: `python3 -m unittest discover -s tests`
5. Update the checks table in `README.md`.

## Reporting bugs

Include the command you ran, the (redacted) output, your Python version,
and a sanitized config snippet that reproduces it. Redact first, post
second.
