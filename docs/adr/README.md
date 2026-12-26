# ADR index
Approved architecture direction 2026-12-15; specific dependencies remain subject to validation.

| ID | Decision |
|---|---|
| 0001 | Modular monolith, independent external services |
| 0002 | Go/PostgreSQL/React/TS/Vite; no mandatory Redis |
| 0003 | Tenant membership, service ACL plus RLS |
| 0004 | Own Runbooks, canonical Markdown; editor POC pending |
| 0005 | Independent Vaultwarden/OIDC; superseded by 0018 |
| 0006 | Stable instance/type/object identity and single typed edge |
| 0007 | REST/MCP shared service authorization, OAuth/DCR/CIMD evaluation |
| 0008 | Independent lifecycle dimensions, optional component accounting |
| 0009 | Existing MirvMon agent, independent modes, remote opt-in — superseded by 0021 |
| 0010 | UX-first, local assets, CI metadata footer |
| 0011 | AGPL-3.0-or-later application; optional Apache-2.0 SDK |
| 0012 | Compose/Portainer and GHCR first |
| 0013 | [Embedded migrations and a separate migration job](0013-embedded-migrations.md) |
| 0014 | [Explicit organization deletion and record disposition](0014-organization-purge.md) |
| 0015 | [Bounded transactional document attachments](0015-runbook-attachments.md) |
| 0016 | [Organization reference data is independent of identity](0016-organization-directory.md) |
| 0017 | [Vault and Identity integration boundaries](0017-vault-identity-boundaries.md) — superseded by 0018 |
| 0018 | [Integrated Vault and Identity](0018-integrated-vault-oidc.md) |
| 0019 | [Standalone Runbooks collection scope](0019-standalone-runbooks.md) — implementation pending |
| 0020 | [Inventory and stock lifecycle](0020-inventory-lifecycle.md) |
| 0021 | [Independent MIRV Agent, protocol v1 and data ownership](0021-mirv-agent.md) — accepted and implemented; verification in [agent-verification.md](../agent-verification.md); supersedes 0009 |

See architecture/deployment/design documents for rationale and consequences. Future changes get numbered ADRs with context, options, decision, consequences, verification.
