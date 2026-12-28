# M.I.R.V. 0.5 — Discovery and MIRV Agent (0.5.0 release notes)

Status: `v0.5.0` is the latest published development release from commit
`8776d3c87c738aa262ab6d3b8d62257b185c377e` (tag `v0.5.0`, published
2026-12-27T04:16:02Z). Published images:
`ghcr.io/mirivlad/mirv:v0.5.0` and the `latest` alias, both resolving to the
manifest digest
`sha256:fe747aa83aa9a5f59b23adbf05003273034994be69009243b720e2ed12c43157`.
The image reports its exact version, commit and build time through
`/api/v1/build` and the UI footer. This is a development release, not a
production-readiness guarantee. This historical note records the published
release state; the GitHub release body itself was generated from commits.

## Included capabilities

- Independent MIRV Agent in this repository (`agent/`, separate Go module and
  binary, disjoint paths/services/packages/keys/API namespaces): outbound
  inventory collection for Linux and Windows, snapshot v1, offline JSON import,
  schedules/requests, changed-state snapshot history, observed-vs-accounting
  matching, discrepancies, composition reconciliation proposals and stock
  suggestions.
- Server `mirv_agent` schema and APIs (migrations 035–051), authenticated
  admin workspace, MCP management with ACL/audit and no secret values, and
  server-trusted unsigned self-update/rollback with Linux DEB/RPM/shell and
  Windows EXE/MSI installers. The release image embeds the unsigned artifact
  manifest with 11 artifacts for version `0.5.0` (`min_version=0.5.0`).
- The Inventory, Runbooks, Vault, identity and MCP functionality available in
  the 0.4 line remains included. No new accounting documents, external
  services or MirvMon integration/remote activation are introduced.

See [docs/agent.md](agent.md), [docs/agent-operations.md](agent-operations.md),
[docs/agent-verification.md](agent-verification.md),
[docs/adr/0021-mirv-agent.md](adr/0021-mirv-agent.md) and the
[GitHub release](https://github.com/mirivlad/MIRV/releases/tag/v0.5.0).

## Upgrade and recovery

`v0.5.0` ships schema 51 (migrations 001–051). Upgrading from
`v0.4.0-rc.2` (schema 34) runs the additive agent and Inventory identity
migrations through the one-shot migration service. Before updating, take a
PostgreSQL dump and a separate protected Vault root-key backup. Migrations are
forward-only; do not start an older binary on the newer schema. The supported
rollback is restoring the pre-upgrade dump with the matching old image.

## Verification and limitations

Automated CI covers agent unit/race/vet/vulnerability checks, artifact builds,
installer/release/unsigned-update smoke, Compose/DB/restore/upgrade/browser
checks and legacy Windows/arm64 cross-compilation. Real target-OS runtime
checks unavailable on tomas (modern/legacy Windows, arm64 hosts) and real
external MCP/HTTPS proxy checks remain post-release owner verification. See
[docs/agent-verification.md](agent-verification.md) and
[docs/deployment.md](deployment.md). Subsequent fixes on `main` are documented
in [docs/release-0.5.1.md](release-0.5.1.md).
