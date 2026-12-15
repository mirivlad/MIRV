# ADR 0014 — Explicit organization deletion and record disposition

Status: accepted for Foundation; module integration pending.

Archive remains reversible and is the normal first step. Only an authenticated
organization owner may permanently delete an archived organization. The UI
requires a deliberate choice and a separate confirmation of the selected UUID.
The API accepts POST /api/v1/organizations/{id}/purge with mode (detach or
delete) and confirmation (the exact organization UUID). CSRF, tenant membership
and archive status are checked on the server. Replaying a completed operation
with the same actor and mode is safe; a different mode is a conflict.

Foundation has no asset/document cards. Both modes physically remove the
organization and its memberships, not user accounts. Historical audit retains
the organization UUID, action, actor and timestamp, but not the deleted name.
The original create request is tombstoned to prevent replay from recreating it.
Audit and tombstone storage are not a restorable organization archive.

## Required contract for subsequent modules

- Before deletion, show counts of affected local records by type and explain the
  chosen disposition. The confirmation must bind to the exact organization and
  mode; verify a fresh impact snapshot transactionally before execution.
- Detach: keep eligible cards, UUIDs, content and history. Place them in a
  restricted unassigned pool (not a globally readable NULL tenant).
  Access is limited to explicitly authorized custodians; former membership alone
  does not grant access. Assignment to another organization requires permission
  on the source pool and target, with an explicit audited action. Do not copy
  old organization ACLs to the target or automatically expose linked resources.
- Delete: explicitly delete local records selected by the organization lifecycle
  service, including dependent local attachments/revisions where appropriate.
  Cross-organization references must be detached without deleting their targets.
  Preserve required minimal audit and retention records. Do not remove external
  MirvMon, TMS, BackupHub or Vault objects, credentials or user accounts.
- All ownership-changing operations must coordinate on the organization lifecycle
  lock. Use transactional database updates and a durable cleanup queue for
  external storage; fail closed on unknown dependencies. Do not use blanket
  ON DELETE CASCADE or ON DELETE SET NULL to implement business-record policy.
  New modules must register their deletion/detachment handler and test both modes
  (authorization, concurrency, retries, rollback, restore and cross-tenant links).
- Foundation's purge function deliberately refuses any unknown direct foreign key
  to organizations, even when the referencing table is empty. Replace this guard
  only when the corresponding lifecycle integration is implemented and tested.
  All future tenant-owned records must have explicit ownership integrity constraints.

No attempt is made to erase historical backups or external systems. Operators
must apply their independent retention policy.
