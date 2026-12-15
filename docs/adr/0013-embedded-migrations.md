# ADR 0013 — Embedded forward-only SQL migrations and a separate migration job

Status: accepted for Foundation, 2026-12-15.

## Context
The initial architecture suggested Goose. The runtime needs an atomic bootstrap of a restricted database role, schema versioning and a compatibility gate. The shipped image must deploy without source files, extra long-running infrastructure or owner credentials in the HTTP process.

## Decision
Use a small explicit embedded SQL migration manifest, PostgreSQL transaction advisory lock, and a version/checksum ledger. Apply the pending manifest in one transaction; never rewrite applied SQL or automatically downgrade. Run a short-lived migration service with database owner credentials before app startup. The application uses a separate NOINHERIT role without owner/superuser/BYPASSRLS powers. Readiness validates role and exact manifest. The database cluster is dedicated to one MIRV instance.

## Consequences
No additional migration dependency at this stage. We own the migration runner and must test lock contention, failure rollback and upgrades. Future large/nontransactional migrations may require a dedicated workflow or Goose. Downgrade is a documented restore, not destructive down SQL. Database owner credentials are sensitive even after the migration job exits; restrict Docker/Portainer admin access and never log them. Changing the owner's environment password does not change an initialized PostgreSQL role. Keep actual data out until authentication and end-to-end authorization are verified.

## Verification
The isolated Compose smoke test initializes the schema, replays migrations while preserving data, rejects an unsafe role, rejects modified checksums and exercises RLS with distinct users and organizations. See tests/schema-smoke.sh.
