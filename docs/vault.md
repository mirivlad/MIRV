# Integrated Vault — implementation and operational boundary

Status: development branch 0.3, development HTTP API and initial browser UI. Do not install or expose
Vault in production yet. See [ADR 0018](adr/0018-integrated-vault-oidc.md).

## Storage and authorization

Migration 016 adds a private `mirv_vault` schema. Record labels and opaque IDs
are metadata; they must not contain secret values. Every record revision holds
only an AEAD envelope, organization ID, record ID, revision, key generation and
actor ID. A separate envelope contains the organization DEK. The root key
itself is not an SQL parameter. PostgreSQL enforces relationships across record
revisions and keys; existing revisions are not updated by the runtime service.

Metadata, reveal, write and grant are independent bits. A creator with
organization owner/admin/editor role receives all four on the new record.
Neither instance nor organization administration alone grants access to other
records. Grant managers can explicitly grant themselves or another current
member rights, so grant management is privileged. Membership deletion removes
grants and increments ACL revisions; re-adding a member does not restore
them. Removing/disabling the final active grant manager is refused. Archive
blocks operations while retaining history. Physical organization purge with
Vault keys is refused until disposition and key ownership are reviewed.

SQL access follows the existing restricted role and fully qualified
SECURITY DEFINER entry-point pattern. Authorization uses the browser session
digest and current organization membership, not a caller-supplied actor ID;
the trusted service role is not an independent security boundary against a
compromised app. Vault HTTP routes are browser-session only. No Vault MCP, search or export entry points are registered.

The internal Go service opens a transaction, authorizes, unwraps the selected
organization key, seals and appends a revision with an expected revision
number, and commits the audit with the write. Disclosure uses a separate
transaction, authenticates both envelopes, and returns plaintext only after
the audit commits. Failed decryption rolls back the disclosure audit. Future
HTTP-level denial/failure logging must be bounded and avoid values. The
in-process root key necessarily enables decryption; memory clearing is
best-effort, not a guarantee of erasure or zero knowledge.

## Provisioning, backup and recovery

RC2 installs a separate persistent vault-key volume at /var/lib/mirv/vault-key
with directory mode 0700 owned by UID 65532. Open Settings → Vault and explicitly
confirm initialization; only an empty, unenrolled Vault may generate a new root.
The file root.bin contains a 16-byte key ID and 32 random key bytes, mode 0600.
It is created exclusively and is never automatically replaced. The database
stores only a root ID and authenticated encrypted check envelope, not root bytes.
Every Vault request checks the actual key and binding. Missing, mismatched,
or invalid keys disable Vault; other modules remain usable.

An older explicit MIRV_VAULT_ROOT_ID / MIRV_VAULT_ROOT_FILE configuration
continues to override the managed directory. Mount that regular 32-byte raw
binary file read-only for UID 65532; keep the UUID with its backup. The
existing encrypted DEKs must all authenticate before root enrollment.

Before using Vault, make separate protected offline copies of the key volume
(or external key file and ID) and database. Do not copy key contents into
environment variables, command history, stdout, tickets, or exports. Preserve
volume identity and file permissions. Stop the app to take a consistent
backup or to change the installed key. Restore the database and matching
key to a separate disposable instance and verify a known record can be
revealed by its authorized owner. Losing the matching key means data loss.

### Offline root rotation

Stop the app, ensure there are no other writers, and back up the matching
database and current root separately. Generate a distinct root in a new
protected directory using the same image, with MIRV_VAULT_ROTATE_NEW_DIR
set and the directory mounted writable by UID 65532; run the image command
vault-keygen. It refuses to overwrite an existing root file.

Run the image command vault-rotate with the migration service owner database
credentials and BOTH old and new directories or explicit files mounted
read-only. Old configuration uses MIRV_VAULT_MANAGED_DIR or
MIRV_VAULT_ROOT_ID / MIRV_VAULT_ROOT_FILE; new configuration uses
MIRV_VAULT_ROTATE_NEW_DIR or MIRV_VAULT_ROTATE_NEW_ID /
MIRV_VAULT_ROTATE_NEW_FILE. The command authenticates old DEKs and rewraps
them, updates the binding and writes the rotation audit in one transaction.
Encrypted record revisions remain unchanged. No file is overwritten. Only
after successful commit install the new root as the app root and restart;
verify ready status and authorized reveal. Retain the old key with its
matching pre-rotation database backup. In an uncertain commit state retain
both keys and check the recorded binding; never regenerate or guess.

Root rewrapping is not per-organization DEK rotation and does not undo
previous exposure. The server process necessarily has decryption capability;
this is not zero-knowledge storage. The separate key protects database-only
backups, not a fully compromised running host.

### Verification

go test ./... and the isolated tests/vault-db-smoke.sh cover crypto,
authorization and encrypted database persistence. tests/vault-managed-smoke.sh
uses a new disposable stack, validates missing/wrong keys, restores a nonempty
database and separate key backup, and rewraps the root offline before reading
the original encrypted record. tests/vault-web-smoke.sh checks the actual UI.
No real user secrets or production volumes are involved. Independent security
review and production deployment acceptance remain outstanding.

## Development browser API and catalog

Migration 017 adds a metadata-only, paginated catalog. An active organization
membership and explicit metadata bit are required; no admin bypass. No
encrypted field names or values are loaded in the list.

- GET /api/v1/vault/status: authenticated binding state and initialization availability.
- GET /api/v1/vault/catalog?org=UUID&offset=0: up to 100 permitted records; omit org for all accessible organizations.
- POST /api/v1/vault/write: org_id, id, label, revision (0 for creation),
  fields (ordered array of name/value strings). Complete replacement;
  an ambiguous retry requires refresh, not automatic overwrite.
- POST /api/v1/vault/reveal: org_id, id, purpose (view/copy).
  Exactly one record, browser session and CSRF required. Response is no-store.
  Copy requests are separately audited; a reveal returns the record, not
  just one field. Metadata labels are not encrypted and must contain no secrets.

The initial UI provides a catalog, creation, full replacement, and an
explicit reveal dialog with masked values and per-field clipboard copy.
No values are persisted in browser storage. Closing the view drops the
component state; memory erasure and clipboard history are not guaranteed.
Grant administration and the initial real-browser scenario are implemented.
Root rotation and nonempty recovery have isolated test scenarios; archival and independent security review remain pending.

## Grant management (development)

Migration 018 adds a paginated, metadata-only member/grant listing for
operators with explicit Manage permission on the specified record.
GET /api/v1/vault/acl?org=UUID&id=UUID&offset=0 returns the ACL version,
actor ID and at most 100 members. POST /api/v1/vault/acl accepts org_id,
id, user_id, permissions (0–15 bitmask), version. Zero removes the grant.
Writes require the existing browser session and CSRF check. Changes
take effect on subsequent requests; already disclosed values cannot
be recalled. Management permits granting oneself reveal access by design.
Organization/instance administration alone grants no Vault access.
The UI edits one member at a time, refreshes after a successful save,
and warns before changing one's own permissions. Catalog visibility
still requires the independent metadata bit. The initial browser grant/revoke acceptance scenario passes.


## Isolated browser regression

Run tests/vault-web-smoke.sh with Docker, Node 22 and Chrome available.
It provisions a disposable Compose project and a synthetic 32-byte root
file readable by the non-root application UID. The fixture uses loopback
HTTP, two synthetic accounts and an isolated Chrome profile. It checks
creation, masked disclosure, actual clipboard copy (explicit test browser
clipboard permission), closing the dialog, complete replacement and
revision increment, grant/revoke and denied direct reveal after revocation,
mobile catalog/dialog dimensions, logout, encrypted revision persistence
and copy audit. The script is included in CI. The test does not prove
secure erasure of browser memory, removal of clipboard history, HTTPS
deployment acceptance, or real deployed HTTPS acceptance. Nonempty recovery is exercised separately.

## Runbook references

Use the source, split or visual editor's Vault reference button, select a visible
record in the document's organization, and save. Markdown stores a generic
label and /vault/ref/<organization UUID>/<record UUID> only. The saved
reader renders a modal button; draft, history, archived and cross-org
references are inactive. Both the current document ACL and Vault reveal
ACL are checked again within the reveal transaction. Deleting the
reference or moving the document across organizations invalidates linked
disclosure. The link is not a capability and does not grant access.
Copying/exporting Markdown carries the opaque IDs, not values.

## Evaluation deployment (0.3.0-rc.2)

Use synthetic or noncritical data until user acceptance and independent
security review are complete. Upgrade the Compose definition to include the
new persistent vault-key volume even if using an external key. For existing
external mounts retain the RC1 configuration and original file and ID:
compose.vault.yaml remains an optional overlay. Do not initialize a new
root for an existing encrypted database. Take and verify separate key and
database backups before upgrades. See deployment.md.
