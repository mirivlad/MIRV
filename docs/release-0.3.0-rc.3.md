# M.I.R.V. 0.3.0-rc.3 — evaluation fixes

Development release; latest tracks this published version, not a production-readiness guarantee. This candidate addresses feedback from RC2.

- Browser history now tracks modules, Runbooks catalog/collections/documents/editor, and directory views. Back/Forward restore the relevant route, reload preserves it, and leaving an unsaved Runbooks edit requires confirmation. Build metadata appears only in the footer.
- Runbooks editor: compact unavailable-Vault notice, link to Vault settings and focus outline kept inside the editor.
- Settings: aligned Vault confirmation checkbox and action buttons, aligned MCP URL and copy button; access to standalone Runbooks is explicitly independent of the selected organizations.
- OAuth: first-party session check restores an existing Strict SameSite session after cross-site navigation, without automatically granting consent. Native form submissions retain the exact Origin and session-bound CSRF checks. Validated callback navigation works with browser CSP; multiple selected organizations are accepted. Expired consent receives a Recovery/Retry page instead of an opaque error when the request Origin is valid.
- Regression tests cover actual browser history and dirty-edit confirmation, cross-site OAuth consent, callback delivery, PKCE exchange, multiple organization selections, and CSRF rejection.

## Upgrade from RC2

No new database migrations or persistent volume changes. Back up PostgreSQL, attachments, configuration and the Vault master key separately, then redeploy the stack with ghcr.io/mirivlad/mirv:v0.3.0-rc.3 or latest. Keep the existing database, attachments and vault-key volumes; do not initialize or regenerate an existing Vault key.

## Acceptance

The exact release image is tested by the release pipeline. Real ChatGPT OAuth and LM Studio Bearer connections through the user's HTTPS reverse proxy, user acceptance and independent security review remain separate before 0.3.0. SSO/OIDC provider and Inventory are not part of this candidate.
