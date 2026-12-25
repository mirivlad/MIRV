# M.I.R.V.
**Modular Inventory, Runbooks & Vault** — Built to remember.

Free, self-hosted infrastructure memory for administrators of multiple organizations.
Not an ITSM, RMM or monitoring replacement.

**Status:** 0.4.0-rc.2 is published as the latest development release; see the [0.4.0-rc.2 release notes](docs/release-0.4.0-rc.2.md). The post-rc.1 test coverage and documentation updates are merged into `main`, but no final 0.4.0 tag or release exists yet. This is early-stage software, not a production-ready release.

- Inventory: assets, components, lifecycle, software and licenses, quantitative stock/lots, cross-organization transfers, portable CSV/XLSX exchange and typed links.
- Runbooks: Markdown documentation, visual editor, attachments, revisions, templates, search and portable ZIP bundles.
- Vault: integrated encrypted secrets with record-level permissions and references.
- Identity: local accounts and a local OAuth authorization server for MCP (not an OIDC provider).
- Planned and not part of 0.4: TMS integration, BackupHub, ChimePort and automatic discovery by the independent MIRV Agent design ([ADR 0021](docs/adr/0021-mirv-agent.md), [docs/agent.md](docs/agent.md)). MirvMon integration and remote activation are excluded; MirvMon is only a source-code donor.

See [architecture](docs/architecture.md), [deployment](docs/deployment.md), [decisions](docs/adr/README.md), [design system](docs/design.md), [roadmap](docs/roadmap.md) and [AGENTS.md](AGENTS.md).

Open `prototype/index.html` locally to explore synthetic demonstration data. No backend, authentication or real inventory in the prototype. The MIRV Agent UX prototype is `prototype/agent/index.html` (synthetic data only; design record). The stage 9 production Agent workspace is available inside the authenticated web application (`web/src/Agents.tsx`, `AgentKeys.tsx`, `AgentSchedules.tsx`, `AgentRequests.tsx`, `AgentImport.tsx`, `AgentDiscovered.tsx`) including discovered-device matching with primary host/component Inventory intake, composition reconciliation proposals, discrepancies, organization policy and stock suggestions.

Server/UI: AGPL-3.0-or-later. MIRV Agent is an independent product in this repository and retains MIT notices for code adapted from MirvMon. The existing MirvMon agent remains in its own repository and license; no runtime or remote-activation integration exists.

See [releases](https://github.com/mirivlad/MIRV/releases), [Inventory](docs/inventory.md), [Runbooks](docs/runbooks.md), [MIRV Agent](docs/agent.md), [MCP](docs/mcp.md) and [Foundation status and local checks](docs/foundation.md). Published containers: `ghcr.io/mirivlad/mirv`. Use the matching release Compose assets; do not deploy main as a release.
