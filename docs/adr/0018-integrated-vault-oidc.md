# ADR 0018 — Integrated Vault and Identity

Accepted direction, implementation and security acceptance pending. Supersedes ADR 0005 and 0017 where they require external providers. User approved 2026-12-16.

## Deployment and trust

M.I.R.V. and PostgreSQL are the only mandatory long-running containers; the existing migration job remains. OpenBao, Vaultwarden and external IdPs may be supported as optional adapters later. No external provider or browser navigation required for the ordinary workflow. Existing deployments without Vault configuration continue to work.

M.I.R.V. is a central identity and infrastructure directory, not a Windows domain controller. Applications remain independently deployable. Authentication through OIDC does not grant application-specific authorization.

## Vault

Use standard XChaCha20-Poly1305 AEAD from x/crypto, crypto/rand, and envelope encryption, never a custom cipher. A random 256-bit root wrapping key is provisioned separately from PostgreSQL, preferably from a read-only secret file. Do not derive encryption keys from operator login passwords. A fresh random 256-bit DEK per organization and key generation is wrapped by the root key. AAD uses fixed domain labels and unambiguous binary UUID/version/key-generation fields; reject malformed identities. Random 192-bit nonces for each encryption. Format is versioned; never silently accept unknown formats. Root key identifiers are explicit and support controlled offline rewrap; data rotation retains old key generations while re-encrypting historical revisions. Never discard required keys. No plaintext secrets, DEKs or root keys in DB, log, MCP, exports or fixtures committed to production. The root key is not an OIDC signing key.

Threat model: encrypted DB dumps alone do not reveal values. Compromise of the live process with root key access, or of the host containing both data and keys, can expose all secrets. Server-side encryption is not zero knowledge; separate organizational keys and AAD do not remove this trust boundary. Local ACLs are not independent cryptographic authorization. No claim that operator signatures protect against a compromised central issuer.

Separate tables for encrypted immutable revisions and key envelopes, metadata and explicit per-record permissions. Default deny including instance admins; explicit authorized creation grants initial access. Read, reveal, edit, grant independently checked, with no metadata leakage; organization membership is an additional constraint. Existing sessions suffice; no mandatory PIN/hardware key. Reveal via same-origin POST with CSRF, no-store, explicit purpose, audit before delivery, bounded response, no bulk reveal. No browser local storage or background cache of values. No plaintext Markdown or MCP tools. References carry opaque IDs and must independently pass both endpoint ACLs; never place values in links. Archive preserves history; permanent org purge fails closed until Vault-specific deletion/detach and key ownership policy is reviewed. Cross-org transfer must decrypt/re-encrypt under destination context and not carry grants automatically.

## OIDC

Select maintained Go OP library after license/dependency and conformance review; do not expand the existing MCP authorization server into a homegrown general OIDC provider. Separate issuer namespace/routes, audiences, client registration, signing keys and token lifecycles. Authorization code + PKCE S256; exact redirect URI allowlist, TLS, state/nonce, issuer/audience, expiration, JWKS and rotation. Explicit client enablement, consent and claim minimization. No implicit flow, password grant, arbitrary dynamic registration or administrator privilege by default. Local users remain authoritative; existing external IdPs optional. Existing MCP OAuth tokens never accepted as identity tokens or Vault sessions. Local account disable, session revocation and logout must constrain issuance; document limits on revocation of already issued offline-validated ID/access tokens. Applications authorize roles independently; no automatic employee account creation.

## Implementation gates

1. AEAD envelope codec and unit tests: wrong key, tamper, context substitution, unknown format, key generation and rewrap. No API at this stage.
2. Root key provisioning, DB schema and strict authorization, versioned writes and transaction audit; verify migration with old releases. Fail closed if key unavailable; ordinary Runbooks and local login still work.
3. Vault UX, authenticated disclosure, negative browser/API/MCP tests, cross-tenant/lifecycle tests and non-empty encrypted backup/restore. Verify separate key recovery and rotation.
4. OIDC library spike, issuer/client/key model and interoperability against a real relying party; negative protocol tests, revocation and independent application ACLs.
5. Dependency/advisory scanning, threat-model review and release approval. No production deployment or release until accepted.
