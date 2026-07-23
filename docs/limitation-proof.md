# Proof of a limitation: automation misses a business-logic flaw

**Claim:** PentAF's automated pipeline (nmap → whatweb → ffuf → nikto → nuclei → zap-baseline →
sqlmap) does **not** find OWASP Juice Shop's *Broken Access Control on baskets* (viewing another
user's basket, an IDOR). We prove it in three parts, as the brief requires: the command + its
output showing the miss, then the manual exploitation that succeeds.

> Fill in the bracketed values and the screenshot when you record the demo; the structure and the
> reasoning are done.

---

## 1. What automation reports (the miss)

Run the full pipeline against Juice Shop:

```bash
docker compose up --build -d
docker compose exec pentaf pentaf scan juice-shop
# or launch it from the dashboard at http://localhost:18091 and open the report
```

Representative result (yours will vary slightly by template version):

```
Scan #<N> — juice-shop — <k> findings
  info:<..>  low:<..>  medium:<..>
  [info    ] whatweb      Technologies detected: Express, Angular, ...
  [medium  ] zap-baseline Missing Anti-clickjacking Header
  [low     ] nuclei       ... (headers, tech, generic exposures)
  ...
```

**Grep the results for the access-control flaw — nothing matches:**

```bash
docker compose exec pentaf pentaf report <N>          # regenerate reports/scan-N.json
grep -iE "basket|idor|access control|authoriz" reports/scan-<N>.json ; echo "exit=$?"
# -> exit=1  (no such finding)
```

**Why it's missed (the technical reason).** nuclei/ZAP fire only when a request→response
*oracle* matches. There is no template for "this basket id belongs to another user", because
whether crossing that boundary is a vulnerability depends on Juice Shop's intended
authorization model — which the scanner has no representation of. Every request in the IDOR is
individually well-formed and returns HTTP 200. See
[`automatable.md`](automatable.md#not-automatable--the-interesting-part).

---

## 2. Manual exploitation (the success)

The basket endpoint trusts the `:id` in the path instead of the identity in the JWT.

1. Register/log in as user **A**; note the returned bearer token and your own basket id (the
   app requests `GET /rest/basket/<A_id>` after login — read it from DevTools → Network).
2. Request a **different** basket id with *your own* token:

```bash
# A_TOKEN = your bearer token; try a neighbouring basket id you do not own
curl -s -H "Authorization: Bearer <A_TOKEN>" \
     http://localhost:13000/rest/basket/1 | jq .
```

Expected: you receive **another account's basket contents** (products, quantities, the other
user's basket id) — HTTP 200, no authorization error. That is the Broken Access Control the
scanners could not express.

*(Alternative equivalent proofs, pick whichever demos cleanly: JWT forged with `alg:none` to
become admin, or the SQLi login bypass `' OR 1=1--` in the email field. Any of these is a flaw
class from the "not automatable" table.)*

---

## 3. Screenshot (attach in the deliverable)

Capture one image showing, side by side:

- the PentAF report / `grep` above with **no** access-control finding, and
- the `curl` response returning **someone else's basket**.

`![limitation proof](./limitation-proof.png)`

---

## Why this matters for the framework

This is exactly the boundary PentAF is designed around: it automates enumeration and detection
to save hours of mechanical work, and hands the analyst clean, evidenced leads — but the flaws
that actually decide an engagement (authorization, logic, chained abuse) still require a human.
The framework makes that handoff explicit rather than pretending full automation is possible.
