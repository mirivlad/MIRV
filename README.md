# M.I.R.V.
**Modular Inventory, Runbooks & Vault** — Built to remember.

Free, self-hosted infrastructure memory for administrators of multiple organizations.
Not an ITSM, RMM or monitoring replacement.

**Status:** `v0.5.1` is the latest published development release (tag `v0.5.1`, schema 53, published 29.12.2026); see the [0.5.1 release notes](docs/release-0.5.1.md). The current branch (schema 56) contains the `v0.5.2` fixes for configured agent package installation, keyless registration with administrator approval, readable inventory results/history and the v0.5.1 inventory snapshot failure ([0.5.2 release notes](docs/release-0.5.2.md)), plus the `v0.5.3` first-PC-inventory workflow, hardware-data quality and virtual-NIC filtering fixes ([0.5.3 release notes](docs/release-0.5.3.md)). Neither `v0.5.2` nor `v0.5.3` is published yet; future release publication remains an explicit owner approval step, and branch pushes never publish releases. The independent MIRV Agent 0.5.x implementation (agent module, installers, admin UI/MCP) is documented in [docs/agent-verification.md](docs/agent-verification.md), with the manual release workflow building and embedding the unsigned artifact catalog and installers into the server image (configured MIRV server is the trust source; no publisher keys; details in [docs/agent-operations.md](docs/agent-operations.md)). This is early-stage software, not a production-ready release.

- Inventory: assets, components, lifecycle, software and licenses, quantitative stock/lots, cross-organization transfers, portable CSV/XLSX exchange and typed links.
- Runbooks: Markdown documentation, visual editor, attachments, revisions, templates, search and portable ZIP bundles.
- Vault: integrated encrypted secrets with record-level permissions and references.
- Identity: local accounts and a local OAuth authorization server for MCP (not an OIDC provider).
- Independent MIRV Agent (0.5.x): outbound inventory collection, offline JSON import, observed-vs-accounting matching, changed-state snapshot history, server-trusted self-update/rollback, Linux DEB/RPM/script and Windows EXE/MSI installers, admin UI and MCP management with ACL/audit. See [ADR 0021](docs/adr/0021-mirv-agent.md), [docs/agent.md](docs/agent.md), [installation/operations/recovery](docs/agent-operations.md), [examples](agent/examples/README.md) and [verification](docs/agent-verification.md). MirvMon integration and remote activation are excluded; MirvMon is only a source-code donor.
- Planned for later releases (0.6+): TMS integration, BackupHub and ChimePort.

See [architecture](docs/architecture.md), [deployment](docs/deployment.md), [decisions](docs/adr/README.md), [design system](docs/design.md), [roadmap](docs/roadmap.md) and [AGENTS.md](AGENTS.md).

Open `prototype/index.html` locally to explore synthetic demonstration data. No backend, authentication or real inventory in the prototype. The MIRV Agent UX prototype is `prototype/agent/index.html` (synthetic data only; design record). The stage 9 production Agent workspace is available inside the authenticated web application (`web/src/Agents.tsx`, `AgentKeys.tsx`, `AgentSchedules.tsx`, `AgentRequests.tsx`, `AgentImport.tsx`, `AgentDiscovered.tsx`) including discovered-device matching with primary host/component Inventory intake, composition reconciliation proposals, discrepancies, organization policy and stock suggestions.

Server/UI: AGPL-3.0-or-later. MIRV Agent is an independent product in this repository and retains MIT notices for code adapted from MirvMon. The existing MirvMon agent remains in its own repository and license; no runtime or remote-activation integration exists.

See [releases](https://github.com/mirivlad/MIRV/releases), [Inventory](docs/inventory.md), [Runbooks](docs/runbooks.md), [MIRV Agent](docs/agent.md), [MIRV Agent operations](docs/agent-operations.md), [MCP](docs/mcp.md) and [Foundation status and local checks](docs/foundation.md). Published containers: `ghcr.io/mirivlad/mirv`. Use the matching release Compose assets; do not deploy main as a release.
