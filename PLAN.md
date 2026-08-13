# Plan — Caseware Collaborate Take-Home (Senior Dev, Identity/Auth)

## Goal
Submit: (1) 1-3 page design doc, (2) optional C#/ASP.NET Core slice, (3) AI session notes, (4) diagrams.
Time budget: 2-3h total. Don't over-engineer, don't hand-roll crypto.

## Problem restated
Build OAuth2/OIDC authorization layer for Collaborate (multi-tenant audit workspace product):
1. **Login** — firm staff via Caseware's central OIDC IdP; external client users via per-firm SAML/OIDC federation. Authorization Code + PKCE, per-firm client config.
2. **Permission checking** — workspace role (owner/contributor/viewer) + resource-level overrides + firm policy. Must run at real-time collaborative scale (tens of thousands of checks/sec) without a DB round-trip per check. Revocation must land within seconds despite long-lived tokens/connections.
3. **On-behalf-of** — (a) client's own system calls Collaborate API for one of their users; (b) internal Collaborate service calls another internal API attributable to the triggering user. Must avoid confused deputy, stay fast, stay consistent with source of truth.

Given: central IdP exists (external dependency, exposes OIDC discovery/token/userinfo). Firms may bring SAML/OIDC IdP. Roles/overrides/policy live in Collaborate's own DB (can add hooks/events on change). Downstream APIs (Document/Financial Data/Comments) validate tokens + scopes/claims only — don't talk to permissions DB. Redis available. AWS shop.

## Architecture decisions (to defend in doc)
- **Login**: ASP.NET Core + external OIDC (`Microsoft.AspNetCore.Authentication.OpenIdConnect`) as a relying party to Caseware's central IdP; use `Microsoft.IdentityModel` / `Duende IdentityServer`-style federated gateway OR AWS Cognito User Pools with per-firm SAML/OIDC identity providers (Cognito natively supports federating multiple SAML/OIDC IdPs per app client, and issues its own normalized tokens) — leans on managed federation instead of hand-rolling multi-IdP brokering. Justify AWS Cognito vs. self-hosted (Duende/IdentityServer) tradeoff explicitly.
- **Permission checking**: access token carries coarse claims (firm_id, user_id, workspace roles at issuance). Fine-grained/resource-level checks go through a **cache-first authorization service** (Redis) populated by DB change-events (outbox/CDC or app-level publish on role/override/policy write) — cache is source-of-truth mirror, not just TTL cache, so revocation propagates in seconds via cache invalidation/pub-sub, not token expiry. Downstream services validate JWT signature/scope locally (no DB call) for coarse checks; call a lightweight internal "authorize" endpoint (backed by Redis) for fine-grained resource checks. This is effectively a simplified policy-decision-point (PDP) pattern.
- **Revocation vs. long-lived tokens**: short-lived access tokens (5-15 min) + refresh tokens; real-time revocation enforced at the PDP/cache layer (not by token expiry) since the spec explicitly says access tokens may still be valid — so authorization must be re-checked against live cache/DB state, not solely trusted from token claims, for anything permission-sensitive.
- **On-behalf-of**: OAuth2 Token Exchange (RFC 8693) — client system exchanges its token for one scoped to the specific user (delegation, `act` claim preserves original actor for audit = avoids confused deputy). Internal service-to-service same pattern: service exchanges caller's token for a narrower downstream-scoped token carrying both subject (acting-for user) and actor (calling service) claims.
- **Framework-first**: ASP.NET Core's built-in `AddAuthentication`/`AddJwtBearer`/`AddAuthorization` (policy-based, `IAuthorizationHandler`) does token validation, signature verification, claims-based policy evaluation — no custom crypto/parsing needed. Justify this explicitly per the assignment's grading criteria.

## Deliverable slice choice
**LOCKED: Option C** (token exchange / on-behalf-of endpoint) — most distinctive, directly demonstrates confused-deputy mitigation and RFC 8693 knowledge, highest signal for "Senior" bar. Also best fit for local-only testing: pure token-in/token-out function, no DB, no external IdP call, no browser redirect needed — testable via xUnit + curl entirely on this machine.

## Locked decisions (2026-08-13, confirmed with user — constraint: everything tested locally, no live cloud)

1. **IdP** — Doc's PRODUCTION recommendation: AWS Cognito (native SAML/OIDC federation per firm, matches AWS-shop constraint, less build work than self-host). BUT implementation/testing itself uses a **locally generated mock/self-signed JWT** (throwaway signing key via `System.IdentityModel.Tokens.Jwt`) — no real IdP, no Cognito account, no AWS dependency to run the slice. This is explicitly allowed by the assignment ("you can assume you're building the authorization layer around it... stub or mock as needed").
   - **Why**: chosen slice (Option C) never needs a login flow — it only exchanges an already-issued token. So the doc can recommend the strongest PRODUCTION answer (Cognito) without that choice blocking local testing at all; the mock JWT and the production recommendation are deliberately decoupled.
2. **Slice** — Option C confirmed (see above).
   - **Why**: highest signal for the "Senior" bar (directly shows RFC 8693 + confused-deputy mitigation, the hardest concept in the brief) AND best fit for the local-only constraint — pure token-in/token-out function, no DB, no external IdP call, no browser redirect, testable with xUnit + curl entirely on this machine. Options A/B are simpler but less distinctive, and still need stub permission data behind them anyway — no local-testing advantage over C.
3. **Redis** — Run a REAL local cache via Docker/Valkey, not just described in the doc: `docker run -d -p 6379:6379 valkey/valkey`. Already have Docker + valkey-cli installed, zero cost, strengthens "production/operational thinking" grading criterion by demonstrating an actual cache-backed check in the implementation slice.
   - **Why**: since everything is being tested locally anyway and the tools were already installed (Docker, valkey-cli) for this exercise, running a real cache costs almost nothing extra but turns "cache-first authorization" from a claim in the doc into a demonstrated code path — stronger evidence for the "production and operational thinking" criterion than prose alone.

## Work breakdown (~2.5h)
1. 15m — Confirm tool install (dotnet ✅ 10.0, Docker ✅, git ✅, valkey-cli ✅). Start local Valkey container.
2. 20m — Scaffold `dotnet new webapi` project, add `Microsoft.AspNetCore.Authentication.JwtBearer` + `System.IdentityModel.Tokens.Jwt` (for generating mock input tokens).
3. 60m — Implement Option C: `/token/exchange` endpoint — validate caller's token (local test signing key), issue new narrower JWT with `sub`=target user, `act`=calling client/service, restricted `scope`. Wire a real Valkey read for the permission/policy lookup backing the exchange decision. Add a rejecting path (wrong scope, expired, malformed).
4. 20m — Minimal tests (xUnit) for exchange success/failure paths.
5. 45m — Write design doc (architecture, implementation plan, testing strategy, evaluation/observability, failure modes/tradeoffs) — 1-3 pages, Markdown. Doc's production recommendation = Cognito; note local slice uses mock JWT per assignment's stub allowance.
6. 15m — Diagram (sequence: login federation; sequence: on-behalf-of exchange) — Mermaid, embed in doc.
7. 10m — AI session notes (what AI helped with, what was corrected, where not to trust AI in this domain — e.g. never trust AI-generated crypto/signature code without review).

## Tooling status
- dotnet SDK 10.0.110 ✅ installed
- Docker 29.7.2 ✅
- git 2.55.0 ✅
- valkey-cli 9.1.1 ✅ (Redis-compatible, use for local cache demo)
- VS Code + C# Dev Kit ✅
- Nothing else required — no AWS/Cognito live resources needed (design-only reference in the doc, not provisioned)

## Next step
Start local Valkey container, scaffold the ASP.NET Core project, implement Option C, then write the design doc.
