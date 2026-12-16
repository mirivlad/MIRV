# M.I.R.V. 0.3.0-rc.2 — evaluation candidate

Development release; latest tracks this published version, not a production-readiness guarantee.

- Compact overview, unified organization directory, local organization filters and creation from the all-organizations view. Unavailable modules are hidden.
- Full-width Runbooks catalog and separate reader/editor, consistent preview and reader, explicit standalone shared/restricted collections and confirmed scope changes, local visual editor toolbar and Vault reference insertion.
- Built-in Vault: explicit initialization in Settings, persistent separate key volume, authenticated key status, all-organization metadata catalog, masked disclosure, copying and access grants. Missing or incorrect keys block Vault without blocking the rest of the application. Offline root rotation and nonempty recovery regression.
- MCP personal tokens support 0 (indefinite) or a chosen lifetime, all/selected/excluded/no organizations and independent access to standalone collections. OAuth consent uses the same authorization model. MCP organization and directory read/create/update tools are permission checked and audited.
- No Vault values, destructive deletion or account administration via MCP.

## Upgrade

Back up PostgreSQL, attachments, configuration and any existing Vault root key separately. Use the updated release Compose file or update the Portainer Git stack to include the new persistent vault-key volume. Apply migrations with the same image as the app. Do not remove existing volumes or regenerate existing keys. An existing externally provisioned key remains supported; see vault.md.

Test on noncritical data. Use Settings -> Vault to initialize an empty Vault explicitly. Use Settings -> MCP -> OAuth to connect a compatible client to the exact public HTTPS /mcp URL.

## Acceptance

The release pipeline runs isolated browser (Chromium and Firefox), authorization, migration, Vault encrypted-data recovery and root-rotation tests. Real ChatGPT/LM Studio connection through the deployed HTTPS proxy, user acceptance and independent security review remain separate before 0.3.0. SSO/OIDC provider and Inventory are not part of this candidate. Vault is not a zero-knowledge system; the running authorized server can decrypt data.
