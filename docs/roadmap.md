# Delivery plan
TMS project 10 tasks 131–139.

1. Architecture, design system, logo/favicon and verified responsive prototypes.
2. Foundation 0.1: organizations, local auth, audit, shell, migrations, API, CI/Compose, backup contract.
3. Runbooks 0.2: docs, revisions, search, attachments, REST/MCP, export/restore.
4. Vault/Identity 0.3: integrated encrypted Vault, in-app secret access, own OIDC provider, optional external providers, emergency access.
5. Inventory 0.4: assets, stock, components, lifecycle, CSV/XLSX.
6. Discovery 0.5: independent MIRV Agent in this repository (separate from MirvMon; no remote activation or MirvMon integration), observations, matching and dedup. Design/UX gate: ADR 0021, docs/agent.md and prototype/agent. Implementation and stage 10 verification/documentation are complete (docs/agent-verification.md, docs/agent-operations.md); `v0.5.0` was published on 27.12.2026 (schema 51); `v0.5.1` (MCP parity and Runbook attachment deletion) was published on 29.12.2026 (schema 53). Current `main` prepares `v0.5.2` (schema 55: configured keyless/auto packages, pending approval registration, inventory result/history fixes); future release publication remains an explicit owner approval step.
7. Integrations 0.6: TMS; later BackupHub/ChimePort (MirvMon integration remains excluded).
8. Stable 1.0: pilot, verified restore, security, documentation, UX.

Release gates: actual clean install/update, tenant isolation tests, security and browser checks, correct metadata, documented recovery, images published. Goals: new asset under 30s, known server search under 5s, one-step doc/secret navigation, one operation component swap, first snapshot without prefilled directories.

For 0.2, real ChatGPT/LM Studio interoperability is explicitly post-release acceptance; the synthetic MCP tests for both authorization methods remain release gates.
