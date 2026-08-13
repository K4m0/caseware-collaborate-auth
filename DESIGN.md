# Collaborate — Identity & Authorization Layer

**Take-Home Architecture & Implementation Exercise — Senior Developer**

---

## 1. High-Level Architecture

Collaborate needs one authorization layer serving three consumers with very different
latency and consistency requirements: interactive users logging in, resource services
checking permissions on every request, and systems acting on behalf of someone else. Each
gets its own component.

```mermaid
flowchart TB
    subgraph Clients
        FS[Firm staff browser]
        EX[External client user browser]
        CS[Client's own backend system]
    end

    subgraph Edge["Collaborate Auth Layer"]
        GW[Auth Gateway<br/>OIDC relying party + federation broker]
        TX["Token Exchange<br/>RFC 8693 · /oauth2/token/exchange"]
        PDP[Authorization Service / PDP<br/>fine-grained decisions]
    end

    subgraph Data
        CACHE[(Redis<br/>permission + delegation projections)]
        DB[(Collaborate DB<br/>roles · overrides · firm policy)]
    end

    subgraph IdPs
        CW[Caseware central IdP<br/>OIDC]
        FED[Per-firm SAML / OIDC IdPs]
    end

    subgraph Downstream["Resource Services"]
        DOC[Document Service]
        FIN[Financial Data API]
        COM[Comments Service]
    end

    FS --> GW --> CW
    EX --> GW --> FED
    CS --> TX
    GW -->|access token| Downstream
    TX -->|narrowed token| Downstream
    Downstream -->|validate signature + scope locally| Downstream
    Downstream -->|fine-grained check| PDP
    TX --> PDP
    PDP --> CACHE
    DB -->|change events: outbox / CDC| CACHE
```

The **Auth Gateway** normalizes every upstream identity into one Collaborate token, so
downstream services never need to know which IdP a user came from. The **PDP** answers "may
this subject perform this action on this resource?" from Redis rather than the database.

### 1.1 Login and federation

Federation is deliberately not hand-built. The recommendation is **AWS Cognito user pools**
with one identity-provider entry per federated firm: Cognito already implements SAML and
OIDC federation, per-app-client configuration, and PKCE, and the organization is already an
AWS shop. Self-hosting Duende IdentityServer buys more control over token shape and consent
at the cost of owning key rotation, metadata refresh, and the protocol surface — not worth
it, because the hard problems in this brief are authorization and delegation, not
authentication.

Firm resolution happens before the redirect, from the email domain or an explicit tenant
hint. Adding a federated firm is therefore configuration, not code — which is what makes
the layer "safe to extend as new client integrations are added."

```mermaid
sequenceDiagram
    participant U as User
    participant GW as Auth Gateway
    participant IDP as Central IdP / firm IdP
    participant API as Collaborate API

    U->>GW: GET /login (firm hint)
    GW->>GW: Resolve firm → IdP config
    GW-->>U: 302 to IdP (Auth Code + PKCE challenge)
    U->>IDP: Authenticate
    IDP-->>U: 302 back with authorization code
    U->>GW: Code + PKCE verifier
    GW->>IDP: Exchange code for tokens
    IDP-->>GW: id_token + access_token
    GW->>GW: Normalize claims (sub, firm_id, workspace roles)
    GW-->>U: Collaborate access token (short-lived) + refresh token
    U->>API: Request + access token
```

### 1.2 Permission checking at collaborative scale

Two requirements pull in opposite directions: tens of thousands of checks per second with
no database round-trip, and revocation landing within seconds. Anything cached in a token
is fast but stale; anything read from the database is fresh but slow. The resolution is to
split checks by how much staleness each can tolerate.

| Check | Where it runs | Freshness |
|---|---|---|
| Signature, expiry, audience, coarse scope | In-process at each resource service, from the token | Bounded by token lifetime (5–15 min) |
| Workspace role, resource override, firm policy | PDP, reading Redis | Seconds, via change events |

The first tier runs locally via ASP.NET Core's JWT bearer handler — no network call, no
shared secret beyond the IdP's public keys. That is what makes the volume affordable, and
it satisfies the constraint that resource APIs never touch the permissions database.

Anything revocable is *not* trusted from the token. Those checks go to the PDP, which reads
a Redis **projection kept in sync by change events** (outbox or CDC) — not a read-through
cache with a TTL. That distinction is what makes revocation fast: removing a user from a
workspace publishes an event, the projection updates, and the next check fails within
seconds. Nothing waits for a token to expire; short token lifetimes (5–15 min) are a
backstop, not the mechanism.

Long-lived connections are where this matters most. An open collaborative editing session
may hold a valid token for its full lifetime, so permission-sensitive operations are
re-checked against the PDP rather than trusted from the connection's original
authorization. Revocation events are also published on Redis pub/sub so active sessions can
be re-evaluated or closed immediately.

### 1.3 On-behalf-of authorization

Both delegation scenarios are the same shape: something holding its own credentials needs
to act as a specific user, and the downstream service must see the user's privilege — not
the caller's. Solved with **RFC 8693 token exchange** (the slice implemented in Part 2).

The confused-deputy risk is a downstream service receiving a call from a highly privileged
internal service and honoring the *service's* privilege while believing it is acting for a
user. Three rules prevent it:

1. The exchanged token's **subject is the target user**, never the caller. A downstream
   service reading `sub` gets the user, so there is no privileged identity to confuse.
2. The **`act` claim records the original caller**, so the call stays attributable in audit
   logs — delegation is visible, not laundered.
3. **Scope can only narrow.** The issued scope is the intersection of the caller's own
   scopes and the delegation grant for that exact (client, user) pair. No exchange can
   produce more privilege than either input.

```mermaid
sequenceDiagram
    participant C as Client system / internal service
    participant TX as Token Exchange
    participant PDP as PDP (Redis)
    participant DS as Downstream service

    C->>TX: POST /oauth2/token/exchange<br/>subject_token + target user + scope
    TX->>TX: Validate caller token (issuer, audience, expiry, signature)
    TX->>PDP: Delegation grant for (client, user)?
    PDP-->>TX: Allowed scopes (or none)
    TX->>TX: requested ∩ caller scopes ∩ granted scopes
    alt Grant exists and scope narrows
        TX-->>C: Token — sub=user, act=caller, 5 min TTL
        C->>DS: Call with narrowed token
        DS->>DS: Validate locally — sees user as subject, caller as actor
    else No grant, or scope widens
        TX-->>C: 403 access_denied / 400 invalid_scope
    end
```

Exchanged tokens live 5 minutes because they exist for one downstream hop. Since the grant
is checked against the live projection on every exchange, revoking a delegation takes
effect immediately — even while the caller's own token remains cryptographically valid.

---

## 2. Implementation Plan

| Phase | Scope | Why here |
|---|---|---|
| 1 | Auth gateway against the central IdP; normalized token; JWT bearer validation in one resource service | Establishes the token contract everything depends on |
| 2 | PDP, Redis projection, change-event publication; coarse checks to token claims, fine-grained to the PDP | Revocation is the riskiest guarantee — prove it before scaling out |
| 3 | Token exchange endpoint and delegation grant storage | Needs a stable token contract and the PDP |
| 4 | Per-firm federation, rolled out firm by firm behind configuration | Additive and isolated; safe once the gateway is stable |
| 5 | Remaining resource services onto the shared authorization middleware | Mechanical once the pattern is proven |

Phases 1–3 are the critical path; phase 4 is last because federation is additive
configuration, not a change to the authorization model.

Framework support is used wherever it exists — `AddJwtBearer` for validation,
policy-based authorization for claim evaluation, `System.IdentityModel.Tokens.Jwt` for
issuing. No token parsing, signature verification, or key handling is written by hand. The
only custom code is the delegation policy and scope-intersection rules, which are business
rules rather than protocol mechanics.

---

## 3. Testing Strategy

**Unit** — authorization rules against an in-memory policy store, no live infrastructure.
The implemented slice covers the token's subject, actor, audience and lifetime; scope
narrowing against both the caller's token and the grant; revocation; and rejection of
expired, wrong-audience, malformed and missing tokens. Negative cases matter more than
positive ones: an authorization bug is almost always a missing rejection.

**Integration** — the endpoint against real Redis/Valkey, including the revocation
sequence. Run in CI with Testcontainers.

**Contract** — assert the token shape downstream services depend on (`sub`, `act`, `scope`,
`aud`), so a claim-contract change fails here rather than in a consuming service.

**Load** — the PDP under realistic traffic, measuring p99 decision latency and cache hit
rate. The design's central claim is that fine-grained checks are affordable at this volume;
that needs a number behind it.

**Revocation timing** — the interval from a permission change committing to the first
denied request. The design promises "within seconds," so it should be asserted, not assumed.

---

## 4. Evaluation & Observability

The metrics that matter are tied to the two promises this design makes — speed and
revocation latency:

- **Decision latency** (p50/p99), split by path: token-local vs. PDP.
- **Revocation propagation time** — change committed → projection updated. Alert on this
  crossing a few seconds; it is the design's weakest guarantee and the one most likely to
  degrade silently.
- **Projection lag** — event queue depth, age of the oldest unapplied change.
- **Decision outcomes** — allow/deny rates per service and scope. A deny spike usually means
  a bad deployment or broken projection; an allow spike is worse.
- **Exchange rejections by reason** — a rise in `invalid_scope` means a client is requesting
  privilege it was never granted, which is worth investigating rather than only counting.

Every decision is logged with correlation ID, subject, actor (from `act`), resource, and
outcome. The actor is what makes delegated calls auditable — without it, on-behalf-of
traffic appears as the user acting directly, which is the exact attribution failure this
design exists to prevent.

---

## 5. Failure Modes & Tradeoffs

| Failure mode | Consequence | Mitigation |
|---|---|---|
| Redis unavailable | Fine-grained checks cannot be made | Fail closed. Coarse token checks still work, so reads continue where the token alone authorizes them, but anything requiring a fine-grained decision is denied. Availability is not worth a wrong allow in an audit product. |
| Change-event pipeline stalls | Revocation silently stops propagating; stale permissions are honored | Alert on projection lag; a heartbeat event proves the pipeline is alive. Periodic full reconciliation against the database catches drift. |
| Cache poisoned or partially written | Wrong decisions at high volume | Projection writes are idempotent and versioned; a decision made against a projection older than a threshold falls back to the database. |
| Token exchange abused to widen privilege | Privilege escalation | Scope intersection is enforced against both inputs, so an exchange can never grant more than the caller already held. |
| Federated firm IdP outage | That firm's users cannot log in | Isolated by design — one firm's IdP failure never affects other firms or firm staff. Existing sessions continue until their tokens expire. |
| Long-lived session outlives a revocation | User keeps access to an open session after removal | Permission-sensitive operations are re-checked against the PDP; revocation events are published so active sessions can be re-evaluated or closed. |

**Tradeoffs accepted:**

*Fail closed over fail open.* In an audit product, denying legitimate access is a support
ticket; allowing revoked access is an incident. The hard dependency on Redis is real and
accepted deliberately.

*Eventual consistency, bounded in seconds.* Strong consistency means a database read per
check, which the throughput requirement rules out. Seconds of staleness is acceptable;
minutes — what token-expiry-based revocation gives — is not.

*Managed federation over self-hosted.* Cognito constrains token shape and customization,
worth accepting to avoid owning protocol and key-management surface that is not
differentiating work.

*Two-tier checking adds a concept.* Engineers must know which checks are token-local and
which need the PDP; getting it wrong means either a slow path or a stale decision. Putting
the choice in shared middleware mitigates it, but it is genuine added complexity — accepted
because one tier cannot meet both the latency and the revocation requirement.

---

## 6. Implemented Slice

`POST /oauth2/token/exchange` implements §1.3 against Valkey, with all three
confused-deputy rules enforced and 14 tests covering token shape, scope narrowing,
revocation, and every rejection path. The IdP is stubbed and development signing keys are
symmetric; production would use asymmetric KMS-backed keys. See [README.md](README.md).
