# Foundation preview

First interactive preview for testing deployment, navigation and design. Not intended for production data.

- Embedded React workspace with local authentication, organization selection, creation and search.
- RU/EN, light/dark themes, responsive layout, logo/favicon and build metadata.
- PostgreSQL migrations, isolated runtime role, RLS and organization audit.
- Docker Compose/Portainer Standalone stack, two persistent services and a one-shot migration job.

Use the release's compose.yaml and env.example. Set two distinct strong database passwords and the exact MIRV_PUBLIC_ORIGIN. For local evaluation bind to loopback; for remote evaluation use a trusted HTTPS reverse proxy. Create the first administrator via the documented bootstrap command on the host. See deployment.md.

Runbooks, inventory, Vault, external integrations, user management, MFA, recovery, and MCP are not implemented in this preview. Do not use real client infrastructure data. This is a prerelease for UX feedback, not a stable release.
