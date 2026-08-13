# AI Usage Notes

I used Claude (via Claude Code) throughout this exercise. Below is what it did, what I had
to correct, and where I would not let it near this domain unsupervised.

---

## Where AI helped

**Scaffolding and boilerplate.** Project structure, package wiring, the test project
reference, the README. This is the least interesting use and the most reliable one.

**Getting a first draft of the token exchange service.** I decided the approach — RFC 8693,
subject is the target user, `act` records the caller, scope intersects against both the
caller's token and the delegation grant. AI turned those rules into a first implementation
quickly. The design decisions were mine; the typing was not.

**Test enumeration.** I asked for the rejection cases and it produced a fuller list than I
would have written by hand on a first pass — wrong audience, expired, malformed, missing,
unsupported token type, scope exceeding the grant, scope exceeding the caller's own token.
For authorization code the negative cases are the ones that matter, so breadth here was
genuinely useful.

**Naming its own coverage gap.** When I asked whether tests existed, AI gave an accurate
split rather than a flattering one: unit tests yes, automated integration tests no — the
end-to-end verification had been manual curl calls, the design document's "run in CI with
Testcontainers" line was a claim without code behind it, and `RedisDelegationPolicyStore`
had zero automated coverage because every unit test used the in-memory fake. It proposed
the `WebApplicationFactory` + Testcontainers test class that closed all three gaps: the
OAuth response contract, HTTP status-code mapping, grants read from a real Redis written to
directly, and revocation taking effect on the next request. The distinction it drew —
"verified once by hand" versus "repeatable in CI" — is one an honest engineer makes and a
demo-focused one skips.

**Drafting prose.** The design document and this file were drafted with AI and edited by me.

---

## Where I corrected or ignored the AI

**It got a security advisory wrong by guessing.** The scaffold pulled in a
`Microsoft.OpenApi` version with a known high-severity advisory. AI's first fix was to pin
`2.0.1` — reasoning, plausibly but incorrectly, that the patch was the version immediately
after the vulnerable `2.0.0`. I had it fetch the actual GitHub advisory, which said the
first patched version was `2.7.5`. The pin was wrong by seven minor versions and would have
left the vulnerability in place while looking resolved. This is the single most instructive
failure of the session: the output was confident, well-formed, and wrong, and only checking
the primary source caught it. The lesson stuck: when Testcontainers later pulled in a
vulnerable `SSH.NET` transitively, the advisory was read first and the pin
(`2026.0.0`) was right the first time.

**A framework behavior it did not anticipate.** The first implementation read the `sub`
claim directly off the validated principal. Nine tests failed. The cause was
`JwtSecurityTokenHandler` remapping inbound claims to the legacy `ClaimTypes.*` URIs by
default, so `sub` was not present under that name. The fix (`MapInboundClaims = false`) is
one line, but the bug is invisible by inspection — the code reads correctly. Tests caught
it; review would not have.

**It broke tests while fixing a test.** Correcting an expired-token helper, AI set
`notBefore` relative to expiry, which fixed the one failing test and broke eight passing
ones by putting `notBefore` in the future for normal tokens. Second attempt was correct. I
mention it because it is the ordinary failure mode of unsupervised AI edits: local fix,
non-local damage, and without a fast test suite you do not find out.

**API drift in the integration tests.** The first draft of the Testcontainers test class
used `ValueTask` for xUnit's `IAsyncLifetime` (correct for xUnit v3, wrong for the v2 this
project uses) and a `RedisBuilder` constructor that is deprecated in the current
Testcontainers release. Both are the same species of error: AI writing against whichever
API version dominated its training data rather than the one actually installed. The
compiler caught both immediately — which is the mitigation: in a statically typed language
these mistakes are loud, but the same drift in a dynamically typed codebase would have
reached runtime.

**A diagram that parsed for the AI and not for me.** A Mermaid sequence diagram used a
semicolon in message text. Semicolons are statement separators in Mermaid, so the diagram
failed to render. AI only found it after I pasted the parser error. It then validated all
three diagrams against the real Mermaid parser rather than eyeballing them — which is what
should have happened before they were committed.

**I ignored a workflow it offered.** I have a `/plan-doc` skill configured that is built for
migration planning in an existing codebase — it wants to scan for consumers and DI
registrations. For a greenfield exercise that scan is meaningless. It was skipped and the
plan written directly. Tooling being available is not a reason to run it.

---

## How I would guide other engineers using AI on this system

**Let AI write the mechanics, never the security rules.** Token parsing, signature
verification, and key handling should come from `System.IdentityModel.Tokens.Jwt` and
ASP.NET Core's authentication stack — not from AI, and not from us. What is left is the
business logic (who may delegate to whom, how scope narrows), and that is exactly the part
a human must specify and review. In this codebase, if AI-generated code is doing
cryptography, the review question is not "is it correct" but "why is this here at all."

**Require a failing test before accepting an authorization fix.** Both real bugs here were
caught by tests, not reading. Authorization defects are usually missing rejections, and a
missing rejection looks like working code — it returns 200 exactly as intended, for the
wrong caller.

**Make it cite the source for anything security-relevant.** Versions, CVEs, spec claims,
protocol details. The advisory incident is the example: AI inferred a patched version
instead of reading the advisory, and the inference was confident and wrong. "Show me where
that came from" would have caught it immediately.

**Watch the blast radius of AI edits, not just the diff.** The test-helper fix looked
correct in isolation. Run the full suite after every AI edit, not at the end of a batch.

**Treat AI output as a draft with a plausible shape.** Its strongest and most dangerous
property is that wrong answers look exactly like right ones. Reviewing AI code is closer to
reviewing an unfamiliar contractor's PR than reviewing a colleague's — no shared context,
no reliable signal of uncertainty.

---

## Where AI should not be trusted in this domain

**Anything that decides access.** The scope-intersection rules in this slice are three lines
of business logic on which the whole confused-deputy guarantee rests. A subtly wrong
intersection — using union, or checking only the delegation grant and not the caller's own
token — still passes the happy path and still looks reasonable. That specific mistake would
be an unbounded privilege escalation, and no test that only checks success would find it.
Rules like these need a human to state them and a human to verify them.

**Threat modeling.** AI is good at implementing a defense once you name the threat. It is
unreliable at telling you which threats matter for *your* system. Nothing in this exercise
would have told an AI that an audit product should fail closed on a cache outage — that
comes from knowing that a wrong allow is an incident and a wrong deny is a support ticket.

**Cryptographic and key-management choices.** Algorithm selection, key rotation, symmetric
vs. asymmetric signing, what may sit in configuration. The development keys in this repo are
symmetric constants; production must not be. AI will follow whatever pattern it saw first,
and a development shortcut promoted to production is a realistic way for that to go wrong.

**Claims about the spec.** RFC 8693 details — `act` semantics, nested actor chains, which
`token_type` values are valid — should be read from the RFC. AI paraphrases specs fluently
and occasionally invents details with the same fluency.

**Operational numbers.** Any latency target, cache hit rate, or revocation-propagation
figure it produces is a plausible-sounding guess. The design document commits to revocation
landing "within seconds"; that is stated as a requirement to be measured and alerted on, not
as a number AI supplied and I believed.

---

## Summary

AI made this faster, mostly on the parts that were not the hard parts. Every consequential
decision — RFC 8693 over a custom delegation scheme, the two-tier permission check, failing
closed on a cache outage, which slice to implement, closing the integration-test gap rather
than shipping a manually-verified demo — was mine, and the real defects it introduced were
all caught by tests or the compiler rather than by reading its output. That is roughly the
right division of labor for identity and authorization work: AI writes, tests verify, and a
human owns anything that decides who gets access.
