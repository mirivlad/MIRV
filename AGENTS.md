# Working agreements

- TMS project 10, tasks 131–139, is the authoritative work tracker. Read relevant tasks first; update verified checklist items only.
- On tomas, work exclusively inside ~/git/MIRV. No changes to existing services or other repositories without authorization. Never commit credentials.
- Go modular monolith, PostgreSQL, React/TypeScript/Vite, canonical Markdown. Integrated Vault and OIDC per ADR 0018; external providers optional. No mandatory broker/search server.
- One existing MirvMon Go agent; no GLPI Agent or duplicate agent. Separate modes, credentials, endpoints, queues; old monitoring unaffected.
- UX is a release gate. Prototype before feature implementation; verify desktop/mobile, light/dark, keyboard, accessibility, empty/error/loading states, RU/EN. No duplicate breadcrumbs; minimum mandatory fields. No global organization selector. Local module filters default to All accessible organizations; organization management belongs to directories and resets to All after creation. Preserve record context and enforce ACL server-side. Archive by default. Explicit permanent organization deletion from archive is supported; preserve minimal audit and follow ADR 0014 for detach/delete semantics. No implicit cross-tenant access or cascading deletion of external objects.
- Original logo, favicon, local assets. Footer: version, linked commit hash, build time, official GitHub link. Generate real metadata at build time.
- REST/MCP share authorized service layer. Explicit tenant scope, independent external ACLs, idempotent mutations, optimistic revision checks, audit. No secret values through MCP.
- Docker Compose and Portainer Stack with published GHCR images, persistent volumes, healthchecks and non-root app. No host Docker socket. Document and verify restore.
- Commit migrations, lockfiles, tests and ADRs. Do not claim release, CI success or production readiness without verification.

## Architecture simplicity and review gate

- Keep complexity proportional to actual requirements. Reuse proven mechanisms from existing projects before designing new ones; do not build for hypothetical future requirements.
- Review necessity before implementation correctness. Unjustified architectural complexity is a review defect. If repeated review cycles expose defects in the same mechanism, stop and reassess whether that mechanism is needed.
- MIRV Agent is a specialized inventory agent, not a remote execution orchestrator. Follow the simplified request, snapshot and self-update architecture in TMS task 230; preserve security, bounded resources and legacy compatibility.
