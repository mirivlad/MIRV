# Foundation — implementation status

Implemented: Go HTTP process, graceful termination, liveness (/healthz), PostgreSQL and schema readiness (/readyz), build metadata (/api/v1/build), Dockerfile, separate production/development Compose files, and CI.

The first migration creates users, organizations, memberships, audit events and a checksum ledger. A short-lived migration job has separate owner credentials; app runs with a non-owner, non-BYPASSRLS runtime role. SQL row-level policies restrict reads by authenticated actor context and audit by organization and role. No public tenant data endpoints exist yet. GUC values are trusted service-layer inputs, not a defense against arbitrary SQL execution by the runtime credential. Future services must set them transaction-locally using verified identities and must separately authorize mutations. Runtime cannot modify or delete audit rows. The identity and membership administration paths, credentials, sessions and CSRF are not implemented.

Local checks on tomas (repository only):

```sh
node tests/prototype-smoke.mjs
./tests/compose-smoke.sh
```

The Compose smoke test starts an isolated stack with random credentials and an ephemeral loopback port. It checks non-root runtime, build metadata, role permissions, tenant isolation, disabled identities, audit restrictions, repeat migration, invalid role and migration history, database outage/recovery. It deletes only its own test containers/volumes.

Next: secure local bootstrap, password hashing, sessions, rate limits, CSRF, service-layer permission checks and organization management; then React shell and footer. Verify backups, restore, upgrades and Portainer before release. This is not a production application; do not store real infrastructure data or expose it publicly.

No published image or production tag yet. Race detector and vulnerability scanning remain release-gate work.
