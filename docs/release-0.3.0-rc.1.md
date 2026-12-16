# M.I.R.V. 0.3.0-rc.1 — Integrated Vault preview

**Development release for evaluation using synthetic or noncritical data only.**
Per release-channel policy, latest tracks the newest published release; it is not a production-readiness guarantee.

- Built-in encrypted organization Vault, no mandatory external services.
- XChaCha20-Poly1305 envelope encryption, independent organization keys,
  encrypted immutable revisions, explicit per-record metadata/reveal/write/manage
  permissions, audit, existing browser session and CSRF protection.
- RU/EN catalog, create/replace/reveal/copy and grant dialogs.
- Runbooks insert organization-bound opaque Vault references. Current saved
  document and Vault reveal permissions are checked independently. Neither
  Markdown nor MCP carries Vault field names or values from this integration.

## Deploy

Back up PostgreSQL and configuration before upgrade. Migrations 016–019
are forward-only. Use identical pinned rc image for app and migrate.
Do not downgrade by switching only the image. Restore the preupgrade DB
if rollback is necessary.

Vault is disabled by default. To enable, provision a separate random
32-byte root key file, a stable UUID, and the read-only app mount described
in [vault.md](vault.md). Do not regenerate an existing root key. Keep
a separate secure offline backup of the key and its UUID.

For Portainer, use the released compose.yaml and merge the app entries
from compose.vault.yaml. See vault.md for the provisioning contract.

## Limitations

Not production-ready for critical secrets. Full nonempty Vault recovery,
operational key rotation, secret archive/purge and independent security
review remain open. Losing the root key makes encrypted data inaccessible.
A compromised live server process can expose the Vault. Existing values
already disclosed or copied cannot be recalled. Only current saved Runbook
references are actionable, not draft/history/archived or cross-org links.
The OIDC provider / SSO and Inventory integration are not in this RC.
Existing MCP OAuth remains separate. No Vault values are exposed by MCP.
