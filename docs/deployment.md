# Deployment contract

Required: app + PostgreSQL. Optional independent Vaultwarden/authentik stacks. Production target ghcr.io/mirivlad/mirv (not published yet). Docker Compose v2+ and Portainer Docker Standalone Stack. Release compose references pinned prebuilt images, no local build context or source clone; persistent database and attachment volumes, private DB network, configurable app port behind TLS proxy, non-root app, health/readiness checks, no Docker socket, no default admin password. Explicit secure first-run setup.

CI embeds version, full commit and UTC build time; footer links to official repo and commit. Document migration compatibility, backup before upgrades and rollback constraints.

Backup consistent checkpoint of database, attachments, instance config and manifest. Restore into isolated stack and verify. Open export Markdown/JSON/CSV plus original files and UUID manifest; no vault secret values. Vault and IdP backed up independently. No deployable release yet.
