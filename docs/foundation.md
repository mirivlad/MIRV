# Foundation — implementation status

Implemented: Go HTTP process, graceful termination, liveness (/healthz), PostgreSQL and schema readiness (/readyz), build metadata (/api/v1/build), Dockerfile, separate production/development Compose files, and CI.

The first migration creates users, organizations, memberships, audit events and a checksum ledger. A short-lived migration job has separate owner credentials; app runs with a non-owner, non-BYPASSRLS runtime role. SQL row-level policies restrict reads by authenticated actor context and audit by organization and role. The identity API exposes authenticated membership-scoped organization listing and instance-admin organization creation with idempotency keys. GUC values are trusted service-layer inputs, not a defense against arbitrary SQL execution by the runtime credential. Future services must set them transaction-locally using verified identities and must separately authorize mutations. Runtime cannot modify or delete audit rows. The second migration adds local credential hashes, SHA-256 session token digests, login budget and organization request ledger. Restricted SQL functions use fixed search paths; runtime has no direct grants on identity tables. Bootstrap is an owner-only CLI operation; it accepts JSON on stdin and requires an empty user directory. Passwords use Argon2id (64 MiB, 3 passes, random salt). Sessions expire after 12 hours; logout revokes the server-side record; re-login rotates the current session. Mutations require configured Origin and a custom CSRF header. HTTPS uses Secure, HttpOnly, SameSite=Strict, host-only cookies; HTTP only for loopback development. A persistent instance-wide budget permits 30 login attempts/minute and two concurrent password checks per process. This conservative first limit can cause temporary denial for legitimate users; refine before wider deployment.

Local checks on tomas (repository only):

```sh
node tests/prototype-smoke.mjs
./tests/compose-smoke.sh
```

The Compose smoke test also exercises the actual web application in Chrome. It starts an isolated stack with random credentials and an ephemeral loopback port. It checks non-root runtime, build metadata, role permissions, tenant isolation, disabled identities, audit restrictions, repeat migration, invalid role and migration history, database outage/recovery. It deletes only its own test containers/volumes.

The embedded React/TypeScript/Vite shell implements real login/logout, organization creation/list/selection/search, account details, language and theme preferences, responsive navigation and build metadata footer. Unimplemented modules are visibly disabled. No demo tenant data is shipped. Next: user/membership administration, MFA, recovery, more granular login throttling and Runbooks. Verify backups, restore, upgrades and Portainer before release. This is not a production application; do not store real infrastructure data or expose it publicly.

Published images and development releases exist; see the [README](../README.md) for the current release status. This foundation status section is historical. End-to-end HTTPS reverse-proxy and session-expiration/disabled-account scenarios still need dedicated verification. CI includes Go race detection, reachable Go vulnerability scanning and npm audit. The preview release workflow requires successful CI for the exact commit and retests the release image before publishing. A test database has been restored from pg_dump with record count, ACL and RLS checks. Full fresh-cluster restore, attachment backup and real Portainer installation remain to be tested.

Organization lifecycle includes archive, restore, rename and explicit permanent removal. The latter requires an archived organization, owner role and selected detach/delete mode. No Inventory/Runbooks cards exist yet; see ADR 0014 for the mandatory future integration. The purge removes organization and memberships but retains minimal audit and idempotency tombstones.
