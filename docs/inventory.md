# Inventory — development slice (migration 025)

The first live service covers individually identifiable assets only. It uses the
existing Go service, PostgreSQL, organization membership, session authentication
and audit. No additional services, users, dependencies or agent are required.
The actual application now uses these endpoints in its Assets and Stock sections; the static prototype is retained for design history.

## Card and lifecycle

A card needs only an organization, a name and a kind. Kinds: server, pc,
network, peripheral, vm, software, component. Optional supplier, inventory and
serial numbers, purchase/warranty dates and notes. No globally unique serial or
inventory number is assumed; IDs are UUIDs. No password or secret fields.

Four independent optional directory references: department_id, location_id,
user_id (employee using the equipment), responsible_id (material custodian).
All references must belong to the same organization and to the appropriate kind.
New references need active records. Existing references to archived directory
records are retained with an archived flag, and can be individually cleared.
Directory references never provide application access.

Allocation (service/warehouse/reserve/repair), condition
(unknown/working/faulty/irreparable), accounting (unrecorded/booked/written_off)
and obsolescence (unknown/current/obsolete) are independent. Archiving only
changes catalog visibility. Physical disposition is initially retained and
cannot be changed by this API; dedicated dated disposition events will follow.

## Session-authenticated API

All endpoints are relative to /api/v1. Current organization membership and
active organization state are checked at each call; direct UUID reads outside
the permitted scope return not found. Owners, administrators and editors write;
viewers read. Instance administration alone grants no asset access.

- GET /inventory/assets: all accessible active organization cards.
  Optional parameters: org (UUID), archived=1, stock=1 (warehouse/reserve),
  kind, allocation, q (name/inventory/serial substring), offset (page 100).
  unassigned=1 selects only the current custodian's private pool and cannot
  be combined with org.
- GET /inventory/assets/{id}: current card with role and directory labels.
- GET /inventory/assets/{id}/history?offset=0: newest first, page 100.
- POST /inventory/write: JSON and ordinary Origin/X-MIRV-CSRF checks.
  Request fields: org_id, action, id (except create), version (zero on create),
  request_key, fields (object). Actions create, update, archive, restore, assign.
  Update is a complete replacement of editable fields; callers must preserve
  fields they do not intend to change. Missing optional fields reset to empty
  or documented default; use null to clear nullable dates and references.
  Create/update accept name, kind, inventory_number, serial_number, allocation,
  condition, accounting, obsolescence, supplier, purchased_on (ISO date),
  warranty_until (ISO date), notes and the four directory UUIDs.
  Other actions omit fields; assign targets an active organization in which the
  current private custodian is an owner or admin. A successful response gives
  the stable id and new version. Exact retries with the same request_key return
  the original result, mismatched reuse fails; stale versions conflict.
  Replay after deletion or loss of access cannot recover card data.

## Organization purge / history boundary

The existing archive-first purge impact now includes assets and their versions.
Unknown module foreign keys and existing Vault protection still block purge.
Both dispositions operate in the same transaction and lifecycle lock as
directories and Runbooks.

- Delete explicitly removes local assets and their revisions before directory
  deletion, but retains minimal audit and idempotency tombstones.
- Detach retains IDs, states and local content; only the initiating custodian
  may read the private pool. Before clearing the four live directory links,
  the detach event saves their most recent labels and IDs. Source history is
  made private to that custodian. An explicit assignment retains card identity,
  notes and state while leaving directory links empty for intentional remapping.
  Destination members can read their own organization's history beginning with
  assignment, not earlier source-only employee names/notes. The former
  custodian can see their private historical events only while still authorized
  to read the current card. No implicit access applies to the source organization.
- A custodian cannot be disabled while holding private assets.

## Acceptance and next work

Migration 025 has been exercised on an independent PostgreSQL 17/Compose
stack: schema access checks, replay, stale revisions, directory reference
validation, archived references, cross-tenant direct-read denial, archive and
restore, purge in both modes, reassignment, history isolation, database restore
of a nonempty card and its history, and update from published 0.3.0. No production
deployment. See tests/inventory_smoke.py.

The browser UI exposes the active/archive catalog, local organization filters
(including the private unassigned pool), type/allocation filters and search,
card details and revision snapshots, creation/editing, archive/restore and
explicit assignment. It uses the same session API and current role checks.
The edit form separates identification, states and directory references and
preserves archived links until deliberately cleared. Stock currently shows
unique assets in warehouse/reserve; it is not the eventual lot ledger.
Routes retain list filters and detail/history state for native Back/Forward.
Changes to a card require the current version and an idempotency key.
The live browser regression suite is web/inventory-smoke.mjs, called by
tests/compose-smoke.sh (Firefox additionally with MIRV_FIREFOX_SMOKE=1).

Still pending: explicit cross-organization transfers between active
organizations, stock lots and
component installation/removal, sale/transfer/recycle records, typed external
links and MCP tools. Future ownership changes and new references must extend
the purge and backup contracts, not bypass them.
