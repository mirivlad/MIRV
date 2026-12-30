# M.I.R.V. 0.5.3 — first PC inventory and hardware data quality (release notes)

Status: prepared for release `v0.5.3` (schema 56) on top of the `v0.5.2`
fixes; **not published yet**. `v0.5.1` (schema 53) remains the latest
published release. Publication requires independent review, green CI on the
exact commit and explicit owner approval through the manual `Release`
workflow (`operation=publish` with an explicit `min_version`); branch pushes
never publish releases. This is a development release, not a production
readiness guarantee.

## Changes

- **System-centric discovered PCs.** The main discovered list now groups
  observations by stable system observation, agent and organization instead of
  showing every component/peripheral as a peer row. Rows show system, org, OS,
  last observation, accounting state, linked asset, discrepancy counts and
  actions; search/filter/organization scoping and pagination cover >100
  systems. Components stay inside the system card. A system card shows a
  readable configuration (motherboard, CPU, total RAM and available modules,
  disks, GPUs, physical NICs, chassis when useful) and separately connected
  peripherals; technical identifiers/raw facts are collapsed. Actions are
  visible immediately on a full-page card with RU/EN, narrow/mobile layout and
  no horizontal overflow. Organization auto-create policies moved to
  **Settings -> Discovered-device policies** with existing owner/admin ACL;
  global discrepancy, inventory/stock proposal views remain available.
- **One-step PC acceptance.** Primary action **Accept into accounting**
  creates the PC plus internal components as primary inventory in one
  confirmation without per-component clicks or stock movements, using the
  existing Inventory lifecycle/audit/idempotency/optimistic concurrency.
  The form uses organization-scoped directory references (employee from Staff,
  distinct from the asset), optional unique inventory number, accounting state,
  department, location and custodian, and shows a preview. Alternative **Link
  to existing card** safely relinks reinstalled/re-registered PCs. Strong-ID
  matches require linking and conflicts/ambiguity cannot be bypassed; weak-ID
  systems show an explicit warning and remain durably bound to the agent and
  observation without unsafe auto-merge. The UI navigates directly to the
  asset card after acceptance and back.
- **Standalone peripherals.** Monitors and printers are standalone
  `peripheral` assets with optional own inventory number linked to the PC via
  existing typed links; keyboards/mice/other peripherals can stay observed or
  be selected for accounting. Reliable unique existing cards are reused (shared
  printers are not duplicated per PC); ambiguous candidates require a choice;
  serial numbers are never invented. Legacy 0.5.2 component-typed monitor/
  peripheral cards are preserved and reused via links without rewriting the
  card's kind, parent or fields; mandatory optimistic version checks protect
  concurrent accept/link mutations.
- **Asset card working context.** The PC asset card shows inventory number,
  employee, department/location, composition, connected standalone
  peripherals, linked agent, latest snapshot, snapshot/change history,
  discrepancies and reconciliation proposals. Unchanged rescans create no
  duplicate snapshot/card/component; real component changes use existing
  reconciliation proposals without automatic stock movement; a disk moved to
  another PC produces a move proposal instead of a duplicate.
- **Collector and normalization quality.** Linux/Windows collectors exclude
  virtual NICs (`veth*`, `docker0`, `br-*`, loopback, VM/tunnel/container
  interfaces) and virtual block devices from material accounting while keeping
  physical NICs and raw technical network data; old snapshots are filtered at
  query/proposal/display time without deleting history. Hardware quality fixes
  add placeholder filtering (`CHASSIS MANUFACTURER`, etc.), disk model/serial
  fallbacks, optional `pci.ids` GPU names without `lspci` or heavy
  dependencies, stable CPU maximum-frequency selection, OS RAM total with
  honest "module details unavailable" when unprivileged SMBIOS is
  inaccessible, and Windows physical-disk/virtual-NIC fallbacks. Virtual NICs
  and CPU frequency scaling no longer cause false snapshot changes. Existing
  cryptographic registration and updates are unchanged.
- **Upgrade compatibility.** Server schema is 56; migration 056 extends
  primary-inventory host fields in place, adds classification/triggers,
  host<->peripheral links, system-centric/adoption APIs and asset agent
  context. Existing agents, credentials, snapshots, manual/primary cards,
  links, history, policies and audit are preserved; schema-055 (0.5.2)
  upgrades are covered by `tests/agent_pc_upgrade.sh`. Rollback remains
  restoring the pre-upgrade dump with the matching old image.

## Verification

- `go test ./...` for server and agent, collector hardware quality tests,
  Windows-tagged compilation with pinned toolchains, frontend check/build.
- `tests/agent-pc-adoption-smoke.py`: real-PC fixture (B650M K, Ryzen 7 7700,
  KINGSTON/MSI disks, monitors, HP LaserJet P1005, keyboard/mouse/ITE/virtual
  NICs, weak IDs/no RAM modules), preview/adopt, peripherals/shared reuse,
  unchanged rescan, strong conflicts, duplicate/concurrent adoption, rollback,
  SSD move proposal, >100 systems pagination, ACL, old-snapshot filtering.
- `tests/agent-pc-e2e.sh` + `web/agent-pc-smoke.mjs`: real Linux agent
  native install/registration/snapshot and full Playwright scenario from
  request result through one-step acceptance to asset card and unchanged
  rescan, plus before/after/narrow screenshots including the narrow adoption
  form; duplicate inventory UI error, readable fixture configuration and
  peripherals, optional peripheral selection, dark/EN link-existing and
  peripheral creation are verified in Chromium and Firefox. Independent
  adversarial API checks cover CSRF/ACL, directory scope, rollback variants,
  strong/ambiguous conflicts, concurrent same/different keys, inventory-number
  and shared-peripheral races, changed-rescan proposals and legacy monitor
  reuse; actual v0.5.1 upgrade is also re-run.
- `tests/agent_pc_upgrade.sh`, `tests/schema-smoke.sh`,
  `tests/inventory_identity_upgrade.sh`, `tests/org-upgrade-smoke.sh`,
  `tests/compose-smoke.sh` (restore, upgrades, browser).
- Windows and arm64 runtimes remain unavailable on `tomas`; only
  cross-compilation/package inspection/Windows-tagged test compilation is
  automated. Unprivileged Linux agents honestly report DMI module details as
  unavailable.

## Upgrade

`v0.5.2` is schema 55; `v0.5.3` is schema 56. Back up PostgreSQL and the
protected Vault root key, run the one-shot migration job, verify readiness and
existing agents/Inventory data, then check a discovered PC card and asset
context. No release, tag, production change or merge is performed until
independent review and owner approval.
