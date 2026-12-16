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

## Root key provisioning contract

Proposed configuration is an explicit canonical nonzero UUID and an absolute
path to a private regular file containing exactly 32 random raw bytes; use a
read-only bind mount readable by the app's non-root UID 65532. The root
loader rejects incomplete configuration, invalid IDs, symlinks, special
files, group/other access, executable modes, wrong file size and all-zero
keys. Keep the directory operator-controlled. Both settings absent disables
Vault. Never replace a missing or incorrect key automatically. The database
and its snapshots must be backed up separately from the root key and its ID.
Restore and root rewrap tools, persistent DEK rotation, provisioning
automation and startup/status integration are future acceptance work. Do not
commit, print, or send root key bytes through the UI.

## Verification

`go test ./...` checks crypto and root file logic. The isolated
`tests/vault-db-smoke.sh` creates a temporary private Docker network, a fresh
PostgreSQL 17 database and a test process using synthetic fixtures. It tests the
015-to-017 migration (including repeat migration), two immutable versions,
independent grants, no admin bypass, cross-tenant denial, stale revision and ACL
conflicts, grant manager safeguards, membership removal, wrong key, tampering,
audit commit/rollback, session revocation and organization archive/purge.
No production database is used. This test is wired into CI; it needs the Go
module cache populated by the preceding normal Go test step.

## Remaining before release

Full startup/restore acceptance, idempotent request handling, grant UI, links
from Runbooks and Inventory, browser negative tests,
archive/transfer/restore and rotation acceptance, backup recovery with actual
encrypted data, documented operations and independent security review.
OIDC provider selection and implementation remain separate.

## Development startup integration

The application now accepts MIRV_VAULT_ROOT_ID and MIRV_VAULT_ROOT_FILE.
Both absent leaves the internal Vault disabled. Invalid or partial
configuration prevents startup with a generic error; no key is generated
automatically. The optional compose.vault.yaml overlay mounts the file
read-only in the app only (not in the migration or database container).
For Portainer, merge its app environment and volume entries into the
base stack when enabling Vault. MIRV_VAULT_ROOT_PATH is a host path;
MIRV_VAULT_ROOT_FILE is the container path. The file must already exist
and be readable by UID 65532. The development HTTP routes are available when the root is configured.
A valid file format does not prove that the key matches existing envelopes;
the internal service authenticates those on use.


## Development browser API and catalog

Migration 017 adds a metadata-only, paginated catalog. An active organization
membership and explicit metadata bit are required; no admin bypass. No
encrypted field names or values are loaded in the list.

- GET /api/v1/vault/status: configuration flag (not a proof of key validity).
- GET /api/v1/vault/catalog?org=UUID&offset=0: up to 100 permitted records.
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
Link integration, archival, key rotation and nonempty Vault recovery remain pending.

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
deployment acceptance, or recovery of a nonempty Vault from backup.

## Runbook references

Use the source/split editor's Vault reference button, select a visible
record in the document's organization, and save. Markdown stores a generic
label and /vault/ref/<organization UUID>/<record UUID> only. The saved
reader renders a modal button; draft, history, archived and cross-org
references are inactive. Both the current document ACL and Vault reveal
ACL are checked again within the reveal transaction. Deleting the
reference or moving the document across organizations invalidates linked
disclosure. The link is not a capability and does not grant access.
Copying/exporting Markdown carries the opaque IDs, not values.

## Evaluation deployment (0.3.0-rc.1)

Use only synthetic/noncritical data until recovery, key rotation and
security acceptance are complete. Provision a fresh key file on the Docker
host in an operator-controlled directory. The app runs as UID 65532;
the file must be a regular 32-byte random binary file, mode 0400 or 0600,
owned/readable by this UID. Do not overwrite an existing file. For example
on a new installation, as root, using a NEW dedicated directory:

    install -d -m 0700 /srv/mirv-vault
    (umask 077; set -C; openssl rand 32 > /srv/mirv-vault/root)
    chown 65532:65532 /srv/mirv-vault/root
    chmod 0400 /srv/mirv-vault/root
    cat /proc/sys/kernel/random/uuid

Use the generated UUID as MIRV_VAULT_ROOT_ID and keep it with the offline
backup of the key. In Portainer add the following to the existing app
environment and volumes (do not replace other entries):

    environment:
      MIRV_VAULT_ROOT_ID: ${MIRV_VAULT_ROOT_ID:?Set Vault UUID}
      MIRV_VAULT_ROOT_FILE: /run/mirv-vault/root
    volumes:
      - type: bind
        source: /srv/mirv-vault/root
        target: /run/mirv-vault/root
        read_only: true
        bind:
          create_host_path: false

Do not pass raw key bytes as environment variables. Do not mount the key
into PostgreSQL or migrate. Existing deployments without the overlay
continue to work with Vault disabled.
