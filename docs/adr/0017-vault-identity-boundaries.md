# ADR 0017 — Vault and Identity integration boundaries

Status: proposed implementation contract for 0.3; provider compatibility and recovery tests pending. Extends ADR 0005, 0006, 0014 and 0016.

## Decision and alternatives

Human-operated credentials belong in independent Vaultwarden (AGPL-3.0), using its existing web vault and Bitwarden-compatible clients. The official Bitwarden server is an alternative, but feature licensing and deployment requirements differ. Do not implement encryption, password synchronization or client decryption in M.I.R.V. Vaultwarden is not the official Bitwarden server and its API coverage is not equivalent: in particular, the organization API is not a general-purpose authorized item metadata API. Bitwarden documents item links, but exact Vaultwarden link behavior must be verified against a pinned real version. Never use a Bitwarden Send link as an item reference.

OpenBao (MPL-2.0) is optional for automated credentials, KV, short-lived credentials and policies. It is not the default human password manager. Do not install it just to make ordinary Runbooks work. No root/service-wide token in M.I.R.V.; no secret value reads or writes in the initial integration.

authentik is the preferred external OIDC provider (community core MIT, enterprise features separately licensed); Keycloak (Apache-2.0) is a standards-based alternative. Use standard OIDC discovery, authorization code and PKCE. Do not couple the application to proprietary user/group APIs or require a paid feature.

## Ownership and authorization

- Each external provider has a stable local integration-instance UUID, approved HTTPS origin, provider type and scope. It owns its own data, ACLs and login.
- First slice: optional provider launchers, configured by the deployment administrator. These identify applications, not secret items. No outbound discovery or health requests for a launcher, no credentials, no token relay. Opening the provider invokes its own authentication.
- Item links require an explicit compatibility POC. A canonical external reference is instance UUID + provider object type + immutable item ID; never an arbitrary bearer-bearing URL. A display label, item ID and relation existence can all be sensitive. No secret item metadata in globally searchable documents, exports, audit payloads or MCP.
- Do not expose shared links unless both the local and external permission decisions can be checked for the requesting user. A provider link that simply prompts for login is not proof of item permission. If no supported API can establish that check, shared item links remain unavailable. Consider explicitly private, per-operator references only after agreeing on a revised ACL contract. Network failure cannot cause deletion or grant access.
- No automatic creation or deletion of external users, vault items, policies, collections or organizations. Local purge only deletes/detaches local references. Employee directory records never become identities automatically.

## OIDC

Use a maintained Go OIDC verifier and OAuth client. Issuer is explicitly configured by the operator, not taken from a login form. Require TLS, exact issuer, signature, audience/authorized party, expiration, nonce and one-use state bound to the browser, with PKCE S256; reject insecure endpoints and unexpected redirects. Keep state/nonce/verifier server-side with short TTL and dedicated callback cookie (not weakening the ordinary Strict session cookie). No automatic account linking based on username or email. Bind an existing operator to an immutable issuer+subject only through explicit authorized linking and proof of control; initially no JIT accounts, no automatic role elevation from claims. After verification use the same local session and ACL as local login. External provider tokens are not MCP tokens. Do not persist upstream access or refresh tokens unless a later reviewed requirement mandates it.

Local emergency login remains available independently of the IdP. Identity disablement, membership changes, revocation and session expiry remain locally enforced. External logout/revocation synchronization is a separate acceptance gate; document maximum remaining local session lifetime until it is implemented. Provider outage must not break local login, Runbooks, directories or existing MCP.

## Operations and recovery

Provider deployments are independent Compose stacks with pinned releases and their own data volumes. No default passwords, secrets embedded in repository or automatic production deployment. Vaultwarden backup must include consistent database backup and relevant data/config/files (including attachments and keys as applicable). OpenBao snapshots are encrypted but still sensitive; protect seal/recovery materials separately and test restoration. authentik requires PostgreSQL and applicable configuration/media/key material; Keycloak realm exports alone are not a full backup. Restore each into an isolated instance, validate identity/ACL behavior and use test-only secrets; no plaintext values in test logs. M.I.R.V. backup retains only local metadata and identity bindings, not provider secrets.

## Delivery order and tests

1. Provider launchers: HTTPS origin validation, no URL credentials/query/fragment, external link rel=noopener noreferrer, no SSRF or requests on render. Disabled by default. Test malformed and lookalike origins, local fallback and no secret API.
2. OIDC test provider fixture: discovery/JWKS signature, issuer/audience/nonce/state, expiry/replay, explicit account binding, disabled account, no accidental role grants; real authentik/Keycloak interoperability remains separate.
3. Vaultwarden pinned-version POC: two orgs, restricted collection, authorized/unauthorized operator, item UUID link, provider outage and no metadata leakage. OpenBao optional POC uses synthetic credentials only. Shared item links blocked until independent ACL proof.
4. Backup/restore drills, documented configuration, security review and 0.3 acceptance. Existing MCP Bearer and OAuth remain separate.

## References reviewed 2026-12-16

- https://github.com/dani-garcia/vaultwarden
- https://github.com/dani-garcia/vaultwarden/wiki
- https://github.com/dani-garcia/vaultwarden/wiki/Backing-up-your-vault
- https://bitwarden.com/help/link-to-an-item/
- https://bitwarden.com/help/public-api/
- https://github.com/openbao/openbao
- https://openbao.org/docs/auth/jwt/
- https://openbao.org/docs/audit/
- https://openbao.org/docs/concepts/storage/
- https://docs.goauthentik.io/add-secure-apps/providers/oauth2/
- https://github.com/goauthentik/authentik/blob/main/LICENSE
- https://docs.goauthentik.io/sys-mgmt/ops/backup-restore/
- https://www.keycloak.org/securing-apps/oidc-layers
- https://www.keycloak.org/docs/latest/server_admin/index.html
