# Collaborate Auth — Token Exchange Slice

Targeted implementation for the Collaborate architecture exercise. It implements the
on-behalf-of problem (Part 1, item 3) as an RFC 8693 OAuth 2.0 Token Exchange endpoint.

See [PLAN.md](PLAN.md) for the decisions behind this slice and the wider design.

## What this demonstrates

A client system (or an internal Collaborate service) presents its own token and asks to
act on behalf of a specific user. The endpoint returns a new, narrower token where:

- the **subject is the target user**, never the calling client, so a downstream service
  can never mistake the client's own privilege for the user's;
- an **`act` claim records the original caller**, keeping the downstream call attributable
  for audit;
- the granted scope is the intersection of what the caller holds and what the delegation
  grant permits — privilege only ever narrows across an exchange.

Together these are what prevent the confused deputy problem.

Delegation grants are read from Redis/Valkey rather than the permissions database, which
is the cache-first read path the design calls for. Because the check is made against live
cache state on every exchange, revoking a grant takes effect immediately even while the
caller's own token is still cryptographically valid.

## Running it

Start the cache:

```bash
docker run -d --name collaborate-valkey -p 6379:6379 valkey/valkey
```

Run the API (seeds demo delegation grants on startup in Development):

```bash
dotnet run --project src/CollaborateAuth
```

Mint a caller token (Development only — stands in for a real identity provider):

```bash
TOKEN=$(curl -s http://localhost:5279/dev/caller-token \
  -H 'Content-Type: application/json' \
  -d '{"clientId":"firm-integrations-app","scope":"engagement:read"}' \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['access_token'])")
```

Exchange it for a token scoped to a specific user:

```bash
curl -s http://localhost:5279/oauth2/token/exchange \
  -H 'Content-Type: application/json' \
  -d "{\"subjectToken\":\"$TOKEN\",\"targetUserId\":\"user-42\",\"scope\":\"engagement:read\"}"
```

Revoke the delegation and try again — the same still-valid caller token is now rejected:

```bash
redis-cli DEL "delegation:firm-integrations-app:user-42"
```

## Tests

```bash
dotnet test
```

**Unit** (14) — the exchange rules against an in-memory policy store: the issued token's
subject/actor/audience/lifetime, scope narrowing against both the caller's own token and
the delegation grant, revocation, and rejection of expired, wrong-audience, malformed, and
missing caller tokens.

**Integration** (6) — the real HTTP endpoint against a real Valkey instance started by
Testcontainers (Docker required): the OAuth response contract, status-code mapping
(200/400/401/403), `RedisDelegationPolicyStore` reading grants written directly to Redis,
and revocation taking effect on the next request after the grant key is deleted.

## Scope of the implementation

Signing uses symmetric development keys, and the caller's identity provider is stubbed —
the exercise explicitly allows mocking the identity provider, and token validation and
signing are delegated to `System.IdentityModel.Tokens.Jwt` rather than hand-rolled.
