- Feature Name: `auth_session_invariant_tests`
- Start Date: 2026-11-28
- RFC PR: not opened yet
- Supabase Issue: none

# Summary
[summary]: #summary

Make the session, refresh-token and authorization-code rules of supabase/auth explicit as a small set of numbered invariants, check them with black-box concurrent tests against a reference model, and keep an executable reproducer for every published advisory that runs against both the vulnerable and the fixed release. Every proposal in this RFC cites the run of [sello](https://github.com/CesarManzoCode/sello) that supports it; nothing here rests on a result that was not measured.

# Motivation
[motivation]: #motivation

Two of the four public advisories that sello reproduces are races or ordering bugs in token handling that the existing unit tests did not catch before release:

- ANT-2026-CGR7Y3J8, "OAuth authorization code single-use not enforced atomically" (fixed in supabase/auth#2612, v2.193.1). <https://red.anthropic.com/2026/cvd/findings/ANT-2026-CGR7Y3J8>
- ANT-2026-CT4ZXP4Z, "Parent refresh token of post-MFA token yields AAL2 without MFA" (fixed in supabase/auth#2624, v2.193.1). <https://red.anthropic.com/2026/cvd/findings/ANT-2026-CT4ZXP4Z>

Both advisories were published without a reproducer. sello turns each one into a black-box test that tells the vulnerable release from the fixed one:

| Advisory | Vulnerable | Fixed | Evidence |
| --- | --- | --- | --- |
| ANT-2026-CGR7Y3J8 | v2.193.0: one attempt had 10 successful (`200`) exchanges of the same code | v2.193.1: exactly 1 successful exchange in each of 20 attempts | `runs/check/k1/c18/report.txt`, `runs/check/k1/c18/v2.193.*/http.jsonl` |
| ANT-2026-CT4ZXP4Z | v2.193.0: the AAL1 refresh token presented after MFA got `200` with `aal2` | v2.193.1: `400`, no access token | `runs/check/k1/c19/report.txt`, `runs/check/k1/c19/v2.193.*/http.jsonl` |
| GHSA-3529-5m8x-rpv3 | v2.163.0: the e-mail link points to `attacker.sello.test` | v2.163.1: the link points to `auth.sello.test` | `runs/check/k1/c13-v2.163.0/report.txt`, `runs/check/k1/c13-v2.163.1/report.txt` |
| GHSA-v36f-qvww-8w8m | v2.184.0: `POST /token?grant_type=id_token` with an attacker issuer and the Apple client id returns `200` | v2.185.0: `400` | `runs/check/k2/ghsa-v36f/report.txt` |

The session behaviour these bugs violate is only partly written down. The [sessions guide](https://supabase.com/docs/guides/auth/sessions) documents single use, the 10-second reuse interval, the parent-token exception and family revocation, but it does not state the scopes of logout or which sessions a password change ends. sello had to take those two rules from the code of the release under test. A written list of invariants would let tests, client libraries and the docs agree on one definition.

The expected outcome is that a regression of any of these rules fails CI before a release, the same way `TestAuthCodeReplayRace` (added with the fix for ANT-2026-CGR7Y3J8) now guards authorization-code reuse.

# Guide-level explanation
[guide-level-explanation]: #guide-level-explanation

Supabase developers would see two new things.

**A page of session invariants.** The sessions guide gains a numbered list. Each item is a rule a client can rely on, for example:

- *Single use.* An active refresh token can be exchanged once; the exchange revokes it and issues its child.
- *Reuse interval.* A revoked token can be exchanged again within the reuse interval counted from its revocation.
- *Parent.* Presenting the revoked parent of the active token returns the active token.
- *Family.* Any other reuse ends the session and revokes all its tokens; every later refresh of that session is rejected.
- *Logout.* `global` deletes every session of the user, `local` the current one, `others` every one but the current one.
- *Password change.* Changing the password from session X ends every other session of the user; X stays valid.
- *AAL.* An access token issued from a refresh token never has a higher AAL than the one the refresh token was issued with.
- *Authorization code.* An authorization code yields at most one successful exchange.
- *Ended session.* No operation succeeds with a deleted or revoked session.

**Concurrent tests that name the rule they break.** A contributor who changes token code runs a test that starts several clients behind a barrier, records each request with its start and end time, and asks a model whether some order of those requests explains every observed response. When none does, the test reports the operation and the invariant, for example `op=11 rule=S7`, instead of a bare assertion failure.

An example from sello on v2.199.0 (`runs/check/k1/refresh-race-n-8-seed-1-rt-version-1/history.jsonl`): eight clients exchange the same refresh token at once and all eight get `200`, which the reuse interval allows; one more exchange inside the interval gets `200`, one after it gets `400`, and every later refresh of the session gets `400`. The model accepts the history and the rows of `auth.sessions` and `auth.refresh_tokens` match its final state (`verdict.txt`: `MODELO OK`, `DB OK`). The same scenario with refresh-token algorithm v2 gives the same verdict (`runs/check/k1/refresh-race-n-8-seed-1-rt-version-2/verdict.txt`).

# Reference-level explanation
[reference-level-explanation]: #reference-level-explanation

## Invariants

The nine rules above, numbered S1 to S9 in sello, each with its source: the sessions guide for S1–S4 and S9, RFC 9700 §2.2.2 for S4, RFC 6749 §4.1.2 for S8, and the code of the release for S5 and the scope of S6, because the docs do not state them. The rules are the same for refresh-token algorithms v1 and v2; only the Postgres observation changes (`auth.refresh_tokens` rows in v1, `refresh_token_counter` of `auth.sessions` in v2).

## Test harness

1. A seed fixes clients, order, millisecond offsets, e-mails and passwords, so a run can be repeated. sello ran `refresh-race` with seed 7 five times on v2.199.0 and got five identical verdicts (`runs/check/k1/c15/run-*/verdict.txt`, `runs/check/k1/c15/meta.json` exit code 0).
2. Concurrent operations start together after a barrier. Each operation is recorded with `t_invoke`, `t_complete` and its HTTP exchanges.
3. The checker searches for a linear order compatible with real time (if A finished before B started, A comes first) in which the model produces exactly the observed results. Because the server clock is not controlled, a reuse within one second of the interval boundary accepts both outcomes.
4. After each scenario the harness reads `auth.sessions` and `auth.refresh_tokens` and compares live sessions and revoked tokens with the model's final state.
5. A violating history is reduced (ddmin over the scenario steps) to a smaller one that reproduces the same rule.

sello ran these scenarios on v2.199.0 and the model accepted each history with a matching database:

| Scenario | What it does | Evidence |
| --- | --- | --- |
| `logout-rotation` | 7 concurrent refreshes of one token race a `local` logout; afterwards every refresh of the session is rejected | `runs/check/k1/logout-rotation-seed-4/` (`MODELO OK`, `DB OK`) |
| `reuse-revoked` | rotation, reuse outside the interval, then refreshes with every token of the family | `runs/check/k1/reuse-revoked-seed-4/` (`MODELO OK`, `DB OK`) |
| `password-change` | three live sessions, password change from one while the others refresh; the other sessions are rejected afterwards and the changing session keeps refreshing | `runs/check/k1/password-change-seed-4/` (`MODELO OK`, `DB OK`) |

## Advisory reproducers

Each published advisory gets a test that runs the same requests against the last vulnerable tag and the first fixed tag and decides from the raw HTTP responses (and, where it applies, the raw e-mail). The four reproducers in the Motivation table follow this shape. In supabase/auth they would live next to the fix, like `TestAuthCodeReplayRace`, and run against the fixed code in CI; the run against the vulnerable tag is a one-time check that the test detects the bug.

## Corner cases

- Reuse-interval boundary: accepted both ways within ±1 s, as above.
- Ambiguous time references for a reuse (last rewrite of the token versus last refresh of the session): the model accepts both success and rejection and only requires rejection when the reuse is outside all of them.
- MFA during refresh: S7 only forbids a higher AAL; it does not require rejecting the AAL1 token after MFA.

# Drawbacks
[drawbacks]: #drawbacks

- Concurrent black-box tests are slower than unit tests and need Postgres; sello's runs above take from under a second to about 13 seconds each (`meta.json` of each run).
- Not seeing a race does not prove its absence. The `refresh-race` runs above use 8 concurrent clients on one machine.
- Writing S5 and the scope of S6 into the docs turns current behaviour into a promise that later changes must keep or deliberately break.
- A model is one more artefact to maintain when the token code changes.

# Rationale and alternatives
[rationale-and-alternatives]: #rationale-and-alternatives

- **Unit tests per fix** (status quo). `TestAuthCodeReplayRace` guards one bug. A model checks every scenario against all nine rules at once, so a new scenario needs steps, not new assertions.
- **Formal verification of the token service.** Stronger, but it verifies a specification of the code, not the HTTP behaviour against a real Postgres, which is where both ANT-2026 bugs showed up.
- **Fuzzing without a model.** Finds crashes and 500s but cannot tell a wrong `200` from a right one; both ANT-2026 bugs returned `200`.
- **Not doing it.** The two ANT-2026 advisories show the cost: atomicity and ordering bugs reached a release.

# Prior art
[prior-art]: #prior-art

- Linearizability checking of recorded concurrent histories against a sequential model, as in Jepsen's Knossos and Porcupine; sello applies the same idea to session state.
- Delta debugging (ddmin, Zeller and Hildebrandt) to reduce a failing input to a minimal one.
- RFC 9700 §2.2.2 (refresh token rotation and reuse detection) and RFC 6749 §4.1.2 (authorization code single use) state the rules that S4 and S8 encode.
- The OpenID Conformance Suite tests protocol messages one flow at a time; it has no concurrent scenarios.
- `TestAuthCodeReplayRace` in supabase/auth (10 concurrent exchanges, expects 1 success) is the closest existing test.

# Unresolved questions
[unresolved-questions]: #unresolved-questions

- Whether S5 and the scope of S6, today taken from the code, are the intended behaviour and should be documented as such.
- Whether the harness should live in supabase/auth (Go, next to the token code) or stay an external tool that CI calls.
- How long the concurrent tests may take in CI.
- This RFC only uses passes and reproductions of already published advisories. Any other result of sello goes through Supabase's disclosure process (<https://hackerone.com/supabase>) before it can be discussed in public.

# Future possibilities
[future-possibilities]: #future-possibilities

- The same invariants checked through the client libraries (supabase-js, `@supabase/ssr`) so that client-side refresh logic is tested against the same rules.
- Session invariants checked across a schema migration with live traffic.
- A reuse-detection metric, so operators can see S4 trigger in production.
