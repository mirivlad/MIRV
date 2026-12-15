# OIDC provider — implementation plan (0.3)

Status: research, not enabled. ADR 0018 supersedes the external-only IdP plan.

## Library selection

- Primary candidate: github.com/zitadel/oidc/v3/pkg/op. Apache-2.0,
  OpenID Foundation-certified project, server and client library, storage
  interfaces, discovery and JWKS support. Evaluate maintained v3/v4 versions
  and their dependency/security status before locking one in.
- Alternative: github.com/ory/fosite. Apache-2.0 OAuth/OIDC framework with
  more protocol assembly and application integration work. Hydra is a
  separate deployable service, not the intended minimum installation.

References:
https://github.com/zitadel/oidc
https://pkg.go.dev/github.com/zitadel/oidc/v3/pkg/op
https://pkg.go.dev/github.com/zitadel/oidc/v4/pkg/op
https://github.com/ory/fosite

## Provider contract

Use a dedicated issuer path, e.g. /oidc, with discovery, authorization,
token, JWKS, userinfo and logout endpoints supplied by the selected library.
Do not reuse /oauth/* for MCP or accept MCP access tokens as identity tokens.
All client IDs, redirects and signing key IDs are explicit. No automatic
registration initially; public clients use PKCE S256 and confidential
clients also authenticate. Only authorization code flow. Validate exact
redirects, state, nonce, issuer, audience, expiration and one-use codes.
Use existing local session to authenticate the operator; do not prompt
for a second login when that session is valid. No automatic privilege from
email, username, instance_admin or employee records. Stable opaque user ID
as subject, minimum openid/profile claims. Relying applications independently
manage memberships and roles. Signing keys distinct from Vault root keys.

## Acceptance

Use synthetic accounts and a real relying party in a disposable stack:
successful and denied consent, wrong redirect/PKCE/nonce/issuer/audience,
replay, account disable, session expiration, signing-key rotation and
logout. Verify no cross-issuer token substitution with MCP. Document
offline validation and logout propagation limits. Do not claim OIDC
certification for M.I.R.V. merely because its library is certified.
