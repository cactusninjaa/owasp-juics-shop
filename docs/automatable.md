# What is automatable in a pentest — and what is not

This is the core analysis the framework is built to demonstrate. PentAF automates the
*mechanical* parts of a web pentest and stops, on purpose, exactly where human judgement
becomes load-bearing.

## Automatable (and why)

| Activity | Tool in PentAF | Why it automates well |
|---|---|---|
| Port / service discovery | `nmap` | Deterministic protocol probing; output is structured (XML) and needs no interpretation to record. |
| Technology fingerprinting | `whatweb` | Pattern-matching on headers/bodies against a signature DB — a pure classification task. |
| Content / endpoint discovery | `ffuf` | Brute-force over a wordlist; a request either resolves or it doesn't. Embarrassingly parallel. |
| Server misconfiguration checks | `nikto` | A fixed checklist of known-bad paths/headers. No target-specific reasoning. |
| Known-vulnerability / CVE detection | `nuclei` | Community templates encode a *precise* request→response oracle per CVE. If the oracle matches, it's a hit. |
| Passive web scanning | `zap-baseline` | Observes traffic for missing headers, cookie flags, info leaks — all rule-based. |
| Confirming a *known* injectable parameter | `sqlmap` | Once a human points it at an injectable input, payload generation and boolean/error/time oracles are fully mechanical. |

The common thread: **a decidable oracle exists**. There is a rule that says "this response
means vulnerable / this port means open", and the rule does not depend on understanding what
the application is *for*.

## NOT automatable — the interesting part

| Class of flaw | Why tools miss it | Example on our targets |
|---|---|---|
| **Business-logic flaws** | No signature exists — the "bug" is that legitimate-looking requests produce an outcome the *business* did not intend. A scanner has no model of intended behaviour. | Juice Shop: applying the same coupon repeatedly; placing a negative-quantity order; leaving a review as another user. |
| **Broken access control / IDOR** | Requires knowing which object IDs belong to which user, and that crossing that boundary is *wrong*. Tools see HTTP 200, not "this basket isn't yours". | Juice Shop: reading another user's basket via `/rest/basket/{id}`. |
| **Authentication / token logic** | Needs understanding of the trust model. A forged-but-well-formed token looks valid to a fuzzer. | Juice Shop: forging a JWT signed with `none` or the leaked key to become admin. |
| **Multi-step exploit chains** | Automation handles one request→response oracle; chaining (leak → craft → escalate) needs a plan and state a scanner doesn't hold. | Chaining an info leak into privilege escalation. |
| **Context-dependent severity / false-positive triage** | A "reflected value" may or may not be exploitable XSS depending on sink and encoding a human must read. | nuclei/ZAP flag *potential* issues that need manual confirmation. |
| **Anti-automation defences** | Rate limits, CAPTCHAs, WAFs and dynamic tokens are *designed* to break unattended tools. | CAPTCHA/anti-automation on sensitive flows. |

The common thread here: **the oracle lives in a human's understanding of intent**, not in the
bytes on the wire. That is why PentAF treats every automated finding as a *lead*, and why the
deliverable includes a hand-exploited flaw the pipeline provably cannot see
(→ [`limitation-proof.md`](limitation-proof.md)).

## How this shapes PentAF's design

- The pipeline is **detection-first**: it enumerates, fingerprints and flags, then makes exactly
  one *exploitation* attempt (`sqlmap`) and only against a parameter a human already identified
  as injectable. It never tries to autonomously "own" the target.
- Findings carry `evidence` and `reference` fields precisely so a human can do the triage the
  tools cannot.
- The scope gate (`scope.yaml`) encodes the one thing that must never be automated away:
  *authorization to test*.
