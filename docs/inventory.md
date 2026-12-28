# Inventory — 0.4 implementation (migrations 025–034)

The live Inventory service covers individually identifiable assets, physical
composition, quantitative stock and software licenses. It uses the existing Go
service, PostgreSQL, organization membership, session authentication and audit.
No additional services, users, dependencies or agent are required. The actual
application uses these endpoints in its Assets and Stock sections; the static
prototype is retained for design history.

## Card and lifecycle

A card needs only an organization, a name and a kind. Kinds: server, pc,
network, peripheral, vm, software, component. Optional manufacturer, supplier,
inventory and serial numbers, purchase/warranty dates and notes. Component
cards may carry a component type (disk, cpu, memory_module, nic, gpu, monitor,
peripheral, baseboard, chassis); different component types are never merged
under generic kind=component. IDs are UUIDs; serial numbers are unique
within an organization, equipment kind/component type and normalized
manufacturer, and inventory numbers are unique within an organization.
Empty values and known placeholders are not identifiers. No password or secret fields.

Four independent optional directory references: department_id, location_id,
user_id (employee using the equipment), responsible_id (material custodian).
All references must belong to the same organization and to the appropriate kind.
New references need active records. Existing references to archived directory
records are retained with an archived flag, and can be individually cleared.
Directory references never provide application access.

Allocation (service/warehouse/reserve/repair), condition
(unknown/working/faulty/irreparable), accounting (unrecorded/booked/written_off)
and obsolescence (unknown/current/obsolete) are independent. Archiving only
changes catalog visibility. Physical disposition is changed only by the dedicated lifecycle transaction below; ordinary edits cannot change it.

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

## Acceptance and verification

Migrations 025–034 are exercised on independent PostgreSQL 17/Compose stacks by
the CI smoke suite and local isolated runs: schema access checks, replay, stale
revisions, directory reference validation, archived references, cross-tenant
direct-read denial, archive and restore, purge in both modes, reassignment,
history isolation, component/disposition lifecycle, stock/lots and transfers,
software/license expiry, CSV/XLSX import/export, typed links, database restore
of nonempty cards/history/links/stock/attachments, and update from published
0.3.0. No production deployment. See `tests/inventory_smoke.py`,
`tests/inventory_composition_smoke.py`, `tests/inventory_software_smoke.py`,
`tests/inventory_exchange_smoke.py`, `tests/inventory_transfer_smoke.py`,
`tests/inventory_links_smoke.py`, `tests/stock_smoke.py`,
`tests/stock_transfer_smoke.py`, `tests/mcp-smoke.py`,
`tests/mcp-stock-smoke.py`, the matching `web/*-smoke.mjs` suites, and
`tests/compose-smoke.sh`.

## Component composition and disposition (026–027)

- GET /inventory/assets/{id}/components?offset=0: installed cards, including
  archived members; authorized parent scope only. GET /inventory/assets/{id}/targets?q=&offset=0:
  active retained physical host candidates in the component's organization.
- POST /inventory/lifecycle: org_id, id, action, version, request_key, fields.
  Current owner/admin/editor only; CSRF and transaction lock are shared with CRUD.
  For action move, use target_id + target_version for installation/direct
  movement, or allocation (warehouse/reserve/repair) for removal. An attached
  component requires source_version, even when it is disposed of. Both host
  versions and the component version advance for a direct move, with audited
  source/target labels. No temporary stock state or duplicate asset.
- For action dispose, fields disposition (sold/transferred/recycled/lost), date
  (YYYY-MM-DD), recipient (required for sold/transferred), optional price as a
  nonnegative decimal string with three-letter currency,
  notes, sanitization (not_recorded/recorded/not_applicable). Price is allowed
  only for sale. A sold/otherwise disposed card stays in the catalog and its
  history, without automatic accounting write-off or archive. Sanitization
  records a claim, not an actual erasure operation. Accounting documents and
  electronic document workflows are out of scope; notes are optional. Migration
  027 leaves prior event snapshots intact. The optional compatibility test
  tests/inventory-disposition-upgrade-smoke.sh checks history and exact retries
  against a preserved 026 test image.
- For disposal of assembled equipment, fields.children contains every installed
  component's id, version and decision (include, warehouse, reserve, repair).
  A missing/extra/stale or archived child aborts the whole operation, including
  any earlier child changes. The amount is the total, recorded only once;
  included child history references the host and disposition, not another sale
  amount. No implicit sale/transfer of Vault or external links.
- A detached private assembly remains connected. Assigning the host assigns the
  full assembly in the same transaction; an attached child cannot be assigned
  separately. Old history remains scoped to the former custodian and the
  destination receives only new assignment revisions.
- Physical composition is one level: servers, PCs, network equipment and
  peripherals can contain individual component cards. Installed cards display
  the host as their placement and cannot be independently edited into stock.
  A host in storage is an asset; installed components are not counted as loose
  stock. Multi-level assemblies are not implemented here.

The browser UI exposes the active/archive catalog, local organization filters
(including the private unassigned pool), type/allocation filters and search,
card details and revision snapshots, creation/editing, archive/restore and
explicit assignment. It uses the same session API and current role checks.
The edit form separates identification, states and directory references and
preserves archived links until deliberately cleared. Stock offers separate tabs for unique assets in warehouse/reserve and quantitative materials.
Routes retain list filters and detail/history state for native Back/Forward.
Changes to a card require the current version and an idempotency key.
The live browser regression suite is web/inventory-smoke.mjs, called by
tests/compose-smoke.sh (Firefox additionally with MIRV_FIREFOX_SMOKE=1).

Still pending: nested assemblies if needed, external integration links and discovery. Future ownership changes and new references must extend
the purge and backup contracts, not bypass them.

## Materials and lots (028)

- GET /inventory/stock?org=&unassigned=0&archived=0&q=&offset=0&low=0:
  paginated, role-filtered items, balances and optional minimum thresholds.
- GET /inventory/stock/{id}, /lots, /history: item details, exact decimal lot
  balances (including depleted lots) and scoped operation history.
- POST /inventory/stock/write: org_id, id (empty on create), action, version,
  request_key and string-valued fields. Operations are transactional with the
  shared Inventory lock; retry the identical payload with the same key.
- create/update: name, unit (piece/meter/kilogram/liter/pack), optional minimum
  and notes (unit immutable). Quantities are decimal strings, up to 3 fractional
  digits except piece/pack which must be integral.
- receive: quantity, date, optional supplier, location_id, notes. consume:
  quantity, date, optional lot_id and notes; oldest lot first without lot_id.
- return: quantity, date, return_event_id, optional location_id and notes.
  Cumulative returns cannot exceed original consumption. Return creates a lot.
- move: quantity, date, location_id, optional lot_id; for transfer into another
  organization, target_org_id selects the destination. A single active item with
  the same normalized name and unit is reused; if absent, it is created atomically
  without copying the source minimum or notes. Multiple matches require explicit
  target_item_id and target_version. Both organizations require write access.
  Original lot dates and suppliers are kept.
- adjust: lot_id, observed quantity (including zero), date and reason in notes.
- extract: exactly one piece, date, optional lot_id, serial_number,
  manufacturer, component_type, host_id and host_version. An individual
  component asset is created atomically, either loose stock or installed in a
  retained same-organization physical host. The card keeps the lot supplier,
  purchase date and location; its create history links the source stock item
  and lot, and stock history links the created asset. Identifier uniqueness and
  duplicate conflicts are enforced by the shared Inventory guard.
- dispose: quantity, date, optional lot_id, disposition (sold/transferred/
  recycled/lost), recipient for sale or transfer, notes; no paperwork.
- archive only at zero balance; restore, private assignment and organization
  purge follow the existing lifecycle contract. Minimum balance alerts appear
  on Overview and the low-stock filter is accessible from the warehouse.

Tests: tests/stock_smoke.py, tests/stock_transfer_smoke.py (cross-organization
quantity transfer and auto-created destination item), web/stock-smoke.mjs,
tests/stock-prototype-smoke.mjs, web/inventory-transfer-smoke.mjs, plus
migration, purge and restore regressions in the Compose smoke suite.


## Direct organization transfer of assets (030)

POST /inventory/lifecycle action transfer uses the existing asset id, version,
request_key and source org_id. Fields: target_org_id, optional notes, children
(array of id and version for all installed components), source_version when
detaching from a host. Both active organizations require write permission.
A host moves with its entire assembly. An independently transferred installed
component is detached and placed in the destination warehouse. Former directory
references are cleared; technical card data and UUID are retained. The transfer
is atomic, versioned and retry-safe. Outgoing and incoming history snapshots
remain scoped separately. Users who can access the current card and former
organization can see its earlier history; destination-only users see only their
authorized snapshots. No new access to former personnel or historical notes is
granted by the transfer. Current card notes travel with the equipment.

## Software and licenses (031)

Software assets support optional software_version, license_type, license_seats
(positive integer up to 1000000, API string), license_until (ISO date or null).
Metadata is included in current cards and all subsequent history snapshots.
Missing keys on older clients' updates preserve the existing software values.
Explicit null clears a value; non-software assets cannot have these fields.
The fields describe entitlement, not activation keys or actual installed seats.
License keys belong in Vault. GET /inventory/software/expiring returns up to
100 accessible retained, non-archived assets with an expired or next-30-day
expiry, oldest first by expiry date then ID; the Overview links directly to the
asset. The same service backs MCP `list_expiring_software` with an explicit
organization and offset pagination. A null date does not generate a reminder.
Software associations with devices are a separate typed-links feature; staff
assignment uses the existing optional reference.

## Portable asset table exchange (032)

The asset list opens Import / export, with a specific organization selected.
GET /inventory/export?org=UUID&format=csv|xlsx exports up to 1000 retained,
active standalone cards (including loose components), using portable field
names. It is not a full backup: assemblies, archived/disposed records,
directory references, organization identifiers, stock lots and history are
intentionally excluded. CSV is UTF-8 with BOM; cells potentially interpreted
as formulas are prefixed with an apostrophe. XLSX uses literal text cells.
An empty export is usable as a header template.

POST /inventory/import accepts org_id, request_key, format, base64 data,
preview (boolean). A single sheet or CSV with unique supported headers must
contain name and kind. Optional portable columns match asset write fields;
dates are ISO text. CSV comma or semicolon delimiters are accepted. Formula
cells in XLSX are rejected. Limits: 1000 records, 6 MiB decoded file, 32 MiB
uncompressed workbook, 4000 characters per cell (field-specific validation
still applies). Import creates new cards only, using existing ACL, validation,
versioning and audit. Preview executes the same transaction and rolls it back;
one invalid row rolls back the entire import. Exact commit replay returns the
original count, changed contents under the same key conflict. Readers may
export, but only editors/admins/owners may import.

## MCP Inventory (033–052)

See [MCP tools](mcp.md). Explicit organization's token scope is checked before
using shared Inventory services; private custody is not exposed. Both
organizations are checked for transfers and historical scopes are filtered
before paging. Migration 052 extends read support with warehouse/reserve stock
filtering, component target candidates, paginated expiring software, link
candidate search and pre-pagination link filters; it also adds `actor_type` to
MCP history snapshots and explicit duplicate identifier errors. Identity
conflict flags are visible through cards and resolved through the same card
update path. Stock and component MCP calls reuse the same stock/lifecycle
services, ACL and idempotency: receipt/consumption/return/adjustment/disposal,
cross-organization moves and transfers, extraction/provenance, install/uninstall,
assembly disassembly/sale and explicit stock/conflict error responses are
covered by `tests/mcp-stock-smoke.py`.

MCP is not a complete parity surface yet; the remaining limitations are
intentional and require separate approval before implementation:

- CSV/XLSX bulk import/export remains REST-only due to binary spreadsheet
  transport, preview/rollback and formula/size validation semantics.
- Private `unassigned` custody listing and `assign` are excluded because MCP
  credentials are organization/membership scoped and cannot represent a
  personal custodian without a new credential model.
- Vault links (including labels and targets) are excluded from MCP to keep
  Vault metadata and secret values outside the integration surface.

## Related records (034)

GET /inventory/assets/{id}/links lists currently accessible typed relationships;
GET /inventory/assets/{id}/link-targets?kind=asset|runbook|vault&q=&offset=
lists searchable candidates. POST /inventory/link accepts id, version,
target_id, target_version (required for a software/device relationship; null
otherwise), kind, action add/remove and request_key. The source must be a
retained active asset and the actor must have write access. Links to software
are bidirectional between a software card and a supported device, in the same
organization. Runbooks may be in the same organization or an authorized
standalone collection. Vault metadata is available only in the same org with
explicit metadata permission; opening the existing Vault dialog does not
reveal anything automatically.

A link never grants access or copies a password. Titles and IDs of inaccessible
targets are not returned, including after ACL changes or organization transfer.
Historically visible asset snapshots record only a generic link change,
without the target's title or ID. A hidden relationship is retained if its
target was merely archived or moves out of scope, and can become visible again
if restored to compatible scope. Permanent removal of either object deletes
only link rows, not any other object. Source and related asset versions advance
on an explicit link change. The current seat entitlement is informational;
software/device associations record actual placements, do not enforce a
licensing policy and do not install software.

MCP supports list_asset_links and write_asset_link for software and Runbooks,
with both credential scope and live ACL required (outside scope for standalone
Runbooks). Vault links are deliberately excluded entirely from MCP.

## Primary inventory from MIRV Agent (045)

`assets.origin` is additive metadata (`''` for ordinary cards,
`primary_inventory` for host/components created or adopted from MIRV Agent
discovery). Accepting a discovered PC allocates its host card and observed
component cards directly attached to it in one Inventory-module transaction
using existing composition tables/triggers and history/audit semantics; no
stock item, lot, receipt, consumption or warehouse balance is read or written.
Component cards use kind `component`, parent host, allocation `service`,
accounting copied from the host, and history `create`/`component_added` events
with snapshot/event origin `primary_inventory`. Repeated adoption/inventory
reuses existing cards by serial/inventory/name and does not duplicate them;
later observed composition changes become agent discrepancies, not automatic
lifecycle writes. Manual acceptance history/audit uses the real user; automatic
policy acceptance uses `actor_type='system'` with null actor id (never a
fabricated user session). Inventory history rows expose `actor_type` and
nullable `actor_id`; `mirv.audit_events` likewise supports system actors.

Migration 046 preserves identical observed components without unique IDs as
separate observations, limits matching to compatible device kinds, and checks
organization-wide active component identifiers before primary intake. A
standalone component or a child of another PC is never moved or duplicated
automatically: the observation becomes `conflict` (or `ambiguous` when several
children match) with candidate cards for manual resolution. Manual PC rebinding
leaves Inventory cards on the previous host and records an open `accounting`
discrepancy plus component conflict markers; stock confirmation rechecks the
system observation's active target-PC binding and stales without stock movement
when it changed or was unlinked.

### Composition reconciliation proposals (047)

Changed snapshots reconcile observed components against actual accounting cards
without changing Inventory. Persisted `inventory_suggestions` propose only
standard operations: install a standalone component, move a component from
another PC, accept a previously unaccounted component, or dismount a missing
component to warehouse; matching stock stays on the existing stock issue+install
suggestion. The same reason keeps its suggestion row across snapshots, a
withdrawn basis becomes stale, and destination/source/identifiers/versions are
rechecked on confirmation. Confirmation executes the existing Inventory
lifecycle/stock/primary transaction (never a parallel accounting path), is
idempotent and audited; rejection/stale decisions never move Inventory property.

Migration 048 tightens composition reconciliation: incomplete snapshots never
produce removal proposals or stale existing ones and removal confirmation
refuses while the current snapshot is incomplete; ignored/unlinked observed
components remain present for removal checks. Serial-less components on a known
re-registered PC match remaining children by normalized primary payload
name/locator, with occupied-asset tracking and multiplicity-group comparison
(equal counts require no arbitrary individual link; only net surplus/deficit is
proposed; additional acceptance never reuses an accounted child). Confirmed
manual component links take precedence over automatic candidates, survive
subsequent snapshots and remain attached to install/move proposals for the
chosen asset, while invalid links surface as explicit conflict.

### Equipment identifier uniqueness (049)

Migration 049 adds explicit `manufacturer` and `component_type` fields and
enforces shared identity rules on every Inventory write path (manual CRUD,
import, warehouse extraction, primary inventory from the agent, agent
suggestion confirmation and transfers). Serial keys use the existing
type-specific normalizer and normalized manufacturer; inventory numbers are
normalized organization-wide. Empty and known placeholder values are ignored.
Partial unique indexes plus a locking database trigger prevent races, return
`duplicate_serial_number` / `duplicate_inventory_number` conflicts and clear
when the conflicting value is corrected. Existing duplicate rows are never
deleted or merged during upgrade: each involved card is marked with
`serial_conflict` / `inventory_conflict`, shown in the UI, and resolved by
editing the card through normal Inventory operations. Agent matching uses the
same type/manufacturer-compatible identifiers, treats missing discriminators
as uncertain instead of false strong matches, allows manual selection for
ambiguity, rechecks duplicates on stock/component suggestion confirmation,
and never proposes dismantling disputed assets before resolution. Equal
serial-less interchangeable component groups are compared quantitatively
without requiring an arbitrary individual card choice.

Migration 050 completes the bridge for existing data: when one card is
corrected, conflict flags are recalculated for the whole old and new identity
groups (including type, manufacturer and organization changes) atomically in
the same transaction, clearing the remaining unique card without another edit.
Legacy cards with missing manufacturer/component type are filled from active
confirmed observation links and their stored facts only when unambiguous;
manual values are preserved, contradictory facts or all disputed final-key
groups (including simultaneously enriched cards whose final keys collide)
remain explicit conflicts for manual resolution, and the same guard/normalizers
are reused with the unique indexes unchanged.
