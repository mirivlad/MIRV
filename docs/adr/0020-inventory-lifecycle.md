# ADR 0020 — Inventory and stock lifecycle

Status: accepted for initial Inventory backend (025) and individual component composition/disposition (026–027). Quantitative stock lots and their operational ledger are implemented in 028; later lifecycle operations remain proposed. TMS #136, #133.

## Domain boundaries

An asset has a stable UUID and an owning organization (or a private, explicitly
custodied unassigned pool inherited from ADR 0014), title, kind and optional
identifiers. Create must work with only organization, title and kind; no agent,
network address, purchase date or employee is required. Physical PCs, servers,
network devices, peripherals, virtual machines, software/license records and
individual components share a catalog but can have kind-specific facts. Model
quantified stock lots separately from serialised components; never treat quantity
as an attribute of a unique physical asset.

Physical placement, assigned user, accountable employee and department are four
independent nullable directory references. An asset never creates a login or
implies access rights. Resolve active same-organization directory entries at
write time. Preserve historical labels/identifiers in audited movements; an
archived employee is not silently replaced or reassigned. Lifecycle operations
must coordinate with directory archive, reassignment and organization purge.

Lifecycle axes are independent:
- allocation: in service, stock, reserve, repair;
- condition: unknown, working, faulty, beyond repair;
- accounting: unrecorded, on books, written off;
- obsolescence: unknown, current, obsolete;
- exit: retained, sold, transferred, recycled, lost, with event date/reason.

Archived is a separate reversible catalog visibility flag. A written-off working
PC may remain in reserve, for example. Sale/transfer/recycling record recipients,
price/currency, optional notes and sanitization where relevant; do not make a recorded
sanitization event a guarantee that data was erased. Disposition is an explicit
transaction, not a combination of implicit side effects from dropdown changes.
Accounting documents and electronic document workflows are out of scope;
027 removes that field from new events while preserving old snapshots.

A component may be installed in at most one parent, same organization, without
cycles. Installation, removal, replacement and movement are atomic events; a component may move directly between physical hosts without a stock stop, or leave a host and be sold, transferred, recycled or marked lost in the same transaction. An installed component cannot be independently moved through the ordinary allocation dropdown. Initial composition is one level: server, PC, network device or peripheral hosts individual components. Nested assemblies remain separate future work. Lot issues/returns cannot produce negative
quantities. Preserve prior configuration, identity and history. Cross-organization
movement needs source and target authorization, must clear or explicitly remap
local directory refs; do not move external or secret records with the asset.

## Security, persistence and delivery

Use private PostgreSQL schema and restricted functions following Directory and
Runbooks. Use UUID and compound ownership integrity for references. Lifecycle
writes require current membership, request key, expected version, audit and
transactional locking. All lists default to all accessible organizations; no
global organization picker. Include local filters and choose org inside create.
Roles follow existing directory policy, not inventory assignment. Never expose
Vault values via Inventory search, exports or MCP; linked secret reveal requires
independent Vault ACL on every request.

Integrate counts and versioned impact into organization purge before registering
any new organization FK. Both detach and delete must be transactionally tested,
including private pool custody and assignment, no cascade into external systems.
A block on an unsupported dependency is preferable to an incomplete delete.

Implement in slices: (1) prototype catalog, independent states, quick create and
asset card; (2) private schema, directory/purge integration, CRUD, archive/access
and history; (3) stock movements and lot accounting; (4) typed links to Runbooks,
Vault, MirvMon and TMS; (5) REST/MCP, import/export and browser/upgrade tests.
No inventory routes or schema will ship from the prototype alone.

Initial implementation: see [Inventory API and lifecycle](../inventory.md). Detach clears live directory references while preserving the previous scope in private history; assignment never grants destination members source-only historical snapshots. Direct movement of individual assets between two active organizations is a separate pending transaction.


Migration 026: one self-referencing parent identity and deferred scope integrity
enforce the composition; all operations share the existing organization lifecycle
lock. Host and component versions advance together for composition events.
Disposing an assembly requires an explicit decision (include or remove to
warehouse/reserve/repair) and current version for every installed component.
The transaction records the total price only at the device level; included
components record participants and the parent reference, not a second price.
Sanitization is a user-recorded claim, not verified erasure. Disposition leaves
catalog history and does not imply accounting write-off or archive. Disposed
and installed individual assets are excluded from the standalone stock view.
Organization detach preserves composition inside the private pool; assigning
the host assigns its attached components atomically, and destination history
starts with assignment. No direct inter-organization movement of individual assets in this slice.

Migration 028: quantitative stock items and lots are independent of asset cards.
Amounts use PostgreSQL numeric(15,3) and decimal strings at the API boundary;
pieces and packs require whole quantities. Each operation records an event,
the item version, actor, date and allocation details. FIFO defaults to oldest
received lot; a particular lot can be selected. Move preserves lot provenance,
and cross-organization movement requires an existing matching destination item
and write permission and current versions on both sides. No negative balance.
Return requires an original consumption event and is bounded by the quantity
consumed less previous returns. Adjustment sets an actual lot balance and
requires a reason. Extraction converts exactly one piece to a unique component
and can attach it to a device atomically, recording the source lot in history.
Archive requires a zero item balance. Zero-balance lots remain viewable for
recount. Minimum stock is optional; the overview shows current low stock.
No accounting documents are introduced. Organization purge supports both
private detach and permanent delete, and destination users do not inherit
previous scope events. Stock events and lots are included in backup tests.


Migration 029 supersedes the requirement to pre-create a destination stock item:
select the receiving organization and room; reuse one active name/unit match,
create it atomically if none exists, or request explicit selection only for
ambiguity. Source thresholds and notes are not copied.

Migration 030 adds atomic active-organization asset transfer: retained host and
all installed components keep UUIDs; separately moved components are detached
to receiving stock. Both scopes require write rights, versions are checked, and
former directory references are cleared. Outgoing and incoming history remains
scoped to authorized organizations; the current card and its technical notes
are retained. No paperwork or new cross-organization directory grants.

Migration 031 extends the software kind with optional version, free-text
license type, entitlement seat count and expiry. Metadata follows identity,
history, transfer, purge and restore. Expiry is a read-only ACL-filtered
Overview warning, not a change to the asset's independent lifecycle.
No activation keys in this model; actual installations are separate links.

Migration 032 provides bounded CSV/XLSX portable-card exchange, not a backup.
Imports go through the existing asset CRUD ACL/validation/history in a single
transaction. Preview rolls back; batch request fingerprints guard exact retries.
No matching/updating by display name, silent merges, or automatic recreation of
assemblies, directory references and stock lots. Excelize is pinned in go.mod;
XLSX cells are literal strings and formula imports are rejected.

Migration 034 stores typed links by immutable IDs. Foreign keys cascade link
rows only when a linked object is permanently removed; no other object is
deleted. Live source and target authorization is checked separately, including
the Vault metadata grant and Runbooks restrictions. Former/inaccessible targets
are absent from results, not exposed by historical snapshots. Software/device
links are bidirectional; no license enforcement or automatic installation.
MCP requires the token's scope on both ends and excludes Vault links.
