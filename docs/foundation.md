# Foundation — initial runtime scaffold

Implemented: Go HTTP process, graceful termination, liveness (/healthz), PostgreSQL readiness (/readyz), build metadata (/api/v1/build), unit tests, Dockerfile and separate image-based / development Compose files. No real user, asset or document data is stored yet. This is not an application release.

Local tests (on tomas, use repository only):

```sh
node tests/prototype-smoke.mjs
./tests/compose-smoke.sh
```

The Compose smoke test starts an isolated temporary stack with random credentials and ephemeral loopback port, checks metadata and non-root app, stops its own DB, checks liveness/readiness, restarts DB and removes only its own containers/volumes. It does not deploy to production.

Next: split migration-owner and restricted runtime database roles before tenant data is accepted. Current bootstrap POSTGRES_USER is a superuser and is appropriate only for this disposable scaffold. Implement migrations and organizations, users/memberships, sessions and local login, audit, React shell and CI-generated footer. Verify isolation and backups, then Runbooks. Do not use this stage for actual infrastructure information or expose it publicly.

CI checks prototype, Go unit tests/vet and Compose integration. No published container image or production tag yet. Race detector and vulnerability scanning remain release-gate work.
