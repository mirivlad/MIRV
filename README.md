# M.I.R.V.
**Modular Inventory, Runbooks & Vault** — Built to remember.

Free, self-hosted infrastructure memory for administrators of multiple organizations.
Not an ITSM, RMM or monitoring replacement.

**Status:** 0.4.0-rc.1 is published as the latest development release; see the [0.4.0-rc.1 release notes](docs/release-0.4.0-rc.1.md). The `inventory-0.4` branch contains additional post-rc.1 test coverage and documentation for the final 0.4.0 preparation, but no final 0.4.0 tag or release exists yet. This is early-stage software, not a production-ready release.

- Inventory: assets, components, lifecycle, software and licenses, quantitative stock/lots, cross-organization transfers, portable CSV/XLSX exchange and typed links.
- Runbooks: Markdown documentation, visual editor, attachments, revisions, templates, search and portable ZIP bundles.
- Vault: integrated encrypted secrets with record-level permissions and references.
- Identity: local accounts and a local OAuth authorization server for MCP (not an OIDC provider).
- Planned and not part of 0.4: MirvMon/TMS integration, BackupHub, ChimePort and automatic discovery.

See [architecture](docs/architecture.md), [deployment](docs/deployment.md), [decisions](docs/adr/README.md), [design system](docs/design.md), [roadmap](docs/roadmap.md) and [AGENTS.md](AGENTS.md).

Open `prototype/index.html` locally to explore synthetic demonstration data. No backend, authentication or real inventory in the prototype.

Server/UI: AGPL-3.0-or-later. Shared MirvMon agent remains in its existing repository and license.

See [releases](https://github.com/mirivlad/MIRV/releases), [Inventory](docs/inventory.md), [Runbooks](docs/runbooks.md), [MCP](docs/mcp.md) and [Foundation status and local checks](docs/foundation.md). Published containers: `ghcr.io/mirivlad/mirv`. Use the matching release Compose assets; do not deploy main as a release.
