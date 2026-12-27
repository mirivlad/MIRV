# MIRV Agent configuration examples

These files are documentation examples with synthetic identifiers and fake
secret-shaped values. Never copy the fake credential or registration key into
a real installation; obtain real values from the MIRV server enrollment flow.

- [`config-linux.json`](config-linux.json) — native Linux agent configuration
  with a cached CRON schedule. Install it as `/etc/mirv-agent/config.json`
  with mode `0600`, owned by `mirv-agent`.
- [`config-windows.json`](config-windows.json) — native Windows agent
  configuration with a cached time-of-day schedule. Install it as
  `%ProgramData%\MIRV\Agent\config.json` with the protected
  SYSTEM/Administrators ACL; installed agents create this ACL themselves.
- [`bootstrap-linux.json`](bootstrap-linux.json) — one-time preseed/batch
  enrollment file for Linux (`/etc/mirv-agent/bootstrap.json`, mode `0600`).
- [`bootstrap-windows.json`](bootstrap-windows.json) — one-time bootstrap file
  for Windows (`%ProgramData%\MIRV\Agent\bootstrap.json`, protected ACL).
  Installing through the signed EXE/MSI/PowerShell flow adds the signed
  release fields automatically; preseed files may either use the same signed
  fields or the minimal enrollment form shown here when the operator supplies
  the file directly.

The authoritative format and security rules are in
[`docs/agent.md`](../../docs/agent.md) and
[`docs/agent-operations.md`](../../docs/agent-operations.md). The files are
validated by `agent/examples/examples_test.go`.
