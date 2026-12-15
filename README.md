# M.I.R.V.
**Modular Inventory, Runbooks & Vault** — Built to remember.

Free, self-hosted infrastructure memory for administrators of multiple organizations.
Not an ITSM, RMM or monitoring replacement.

**Status:** 0.1 Foundation preview is published. The main branch contains the upcoming 0.2 Runbooks milestone. This is early-stage software, not a mature production release.

- Inventory: assets, components, lifecycle, software and licenses.
- Runbooks: Markdown documentation, attachments, revisions and search.
- Vault: independent password manager integration, references only.
- Identity: optional OIDC and independent local emergency login.
- Integrations: MirvMon, TMS; later BackupHub and ChimePort.

See [architecture](docs/architecture.md), [deployment](docs/deployment.md), [decisions](docs/adr/README.md), [design system](docs/design.md), [roadmap](docs/roadmap.md) and [AGENTS.md](AGENTS.md).

Open `prototype/index.html` locally to explore synthetic demonstration data. No backend, authentication or real inventory in the prototype.

Server/UI: AGPL-3.0-or-later. Shared MirvMon agent remains in its existing repository and license.

See [releases](https://github.com/mirivlad/MIRV/releases), [Runbooks](docs/runbooks.md), [MCP](docs/mcp.md) and [Foundation status and local checks](docs/foundation.md). Published containers: `ghcr.io/mirivlad/mirv`. Use the matching release Compose assets; do not deploy main as a release.
