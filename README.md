# PentAF — Pentest Automation Framework

PentAF orchestrates a Kali toolchain into a single, repeatable web-app scanning pipeline with a
live web dashboard, normalized findings, and exportable reports. It runs **only against
explicitly authorized targets** (a `scope.yaml` allowlist enforced before any tool executes) and
is built to demonstrate a specific thesis: *automation handles the mechanical parts of a pentest;
the flaws that decide an engagement still need a human.*

Targets shipped in scope: **OWASP Juice Shop** and **DVWA**, both bundled in the compose stack.

---

## Quickstart (one command)

```bash
docker compose up --build
```

Then open the dashboard at **http://localhost:18091**. That's the whole setup — the stack builds
the Kali-based framework image and starts both authorized targets on a shared network:

| Service | URL (host) | Notes |
|---|---|---|
| PentAF dashboard | http://localhost:18091 | launch scans, watch live progress, read reports |
| OWASP Juice Shop | http://localhost:13000 | authorized target |
| DVWA | http://localhost:18080 | authorized target (`admin` / `password`) |

Pick a target on the dashboard, click **Run scan**, and watch each tool report in real time.

> First scan is slower: `nuclei` downloads its templates and `zap-baseline` warms up a JRE.

### Changing host ports

Host ports are chosen to avoid clashing with services already running on your Kali box (the CTF
environment often has a Juice Shop on `:3000` already). Override any of them without editing
files — the **internal** ports the scanner uses never change, so scans are unaffected:

```bash
# defaults shown; set only what you need to move
PENTAF_UI_PORT=18091 JUICE_PORT=13000 DVWA_PORT=18080 docker compose up --build
```

or put them in a `.env` file next to `docker-compose.yml` (see `.env.example`). In the CTF lab,
`:18090` is the Kali desktop and `:3000` is the provided Juice Shop — this stack avoids both. If
`18091` is also taken, pick any free port for `PENTAF_UI_PORT` and browse there instead.

### Headless / CLI

```bash
docker compose exec pentaf pentaf targets        # list authorized targets
docker compose exec pentaf pentaf scan dvwa      # full pipeline, prints a summary
docker compose exec pentaf pentaf report 1       # regenerate reports/scan-1.{html,json}
```

---

## Architecture

```
                     ┌──────────────────────────────────────────────┐
   Browser ──────────►  FastAPI web UI (dashboard, SSE live view)    │
                     │        src/pentaf/web, main.py                │
                     └───────────────┬──────────────────────────────┘
                                     │ start_scan_background()
                     ┌───────────────▼──────────────────────────────┐
                     │  Orchestrator  (core/orchestrator.py)         │
                     │  1. scope gate ► 2. run tools in order ►      │
                     │  3. normalize ► 4. persist ► 5. stream        │
                     └───┬───────────────┬───────────────┬──────────┘
             scope.py    │        runner.py (async       │   models.py + db.py
        (allowlist gate) │        subprocess + timeout)   │   (SQLite: Scan, Finding)
                         │                                │
              ┌──────────▼────────────────────────────────▼───────────┐
              │  Tool adapters (tools/*.py) — one per Kali binary       │
              │  nmap · whatweb · ffuf · nikto · nuclei · zap · sqlmap  │
              │  each: build_argv(target) + parse(output) -> Findings   │
              └────────────────────────────────────────────────────────┘
                                     │
                          report/ (HTML + JSON export)
```

**Design choices**

- **Adapter pattern** — every tool implements the same `Tool` interface (`build_argv` +
  `parse`), so adding a tool is one file and the parser is unit-testable without the binary.
- **One execution chokepoint** — all subprocesses go through `core/runner.py`, which enforces
  timeouts and turns a missing binary into a graceful `missing` status instead of a crash.
- **Fail-closed scope gate** — `core/scope.py` refuses any target not in `scope.yaml`. This is
  the framework's central safety control.
- **Detection-first pipeline** — enumerate/fingerprint/flag, then exactly one *exploitation*
  step (`sqlmap`) against a human-identified injectable parameter. Findings are leads for triage.

## Tools & justification

| Stage | Tool | Role |
|---|---|---|
| Recon | `nmap` | open ports + service/version (XML parsed) |
| Fingerprint | `whatweb` | technology stack identification |
| Discovery | `ffuf` | directory/endpoint brute-force |
| Misconfig | `nikto` | known-bad paths/headers checklist |
| Vuln scan | `nuclei` | templated CVE/misconfig detection (JSONL) |
| Passive scan | `zap-baseline` | header/cookie/info-leak passive rules |
| Exploit | `sqlmap` | confirm SQLi on a known injectable param (DVWA) |

Rationale for the split — and what these tools *cannot* find — is in
[`docs/automatable.md`](docs/automatable.md).

---

## Safety & authorization

Testing a host you are not authorized to test is illegal. PentAF enforces this in code:

- Every scan calls `resolve_target()` first; anything not in `scope.yaml` raises `ScopeError`
  and **no tool runs** (the web API returns `403`).
- To test a different lab machine, add it to `scope.yaml` — that edit is your explicit
  authorization record.

## The limitation proof (graded deliverable)

The pipeline deliberately cannot find business-logic / access-control flaws. We prove it against
Juice Shop's basket IDOR — command, output showing the miss, and the manual exploit — in
[`docs/limitation-proof.md`](docs/limitation-proof.md).

The `sqlmap` step needs an authenticated DVWA cookie to reach the SQLi page:

```bash
# log in to DVWA (http://localhost:18080, admin/password), set security=low, copy the cookie:
export PENTAF_DVWA_COOKIE="PHPSESSID=<value>; security=low"
docker compose up -d          # cookie is passed through to the pentaf container
```

---

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest            # scope gate + every tool parser (no binaries needed)
ruff check src && black --check src
```

Run the framework outside Docker (needs the Kali tools on PATH —
`kali_scripts/install_tools.sh`):

```bash
pentaf serve                  # dashboard on :8000
pentaf scan juice-shop        # headless
```

> Supported Python: 3.11–3.12 (Kali default). The bundled image uses it.

## Layout

```
src/pentaf/       core/ (orchestrator, runner, scope, db, models)
                  tools/ (one adapter per binary)
                  report/ (HTML + JSON)  web/ (FastAPI UI)  cli.py  main.py
kali_scripts/     install_tools.sh, recon.sh, quick_scan.sh
docs/             automatable.md, limitation-proof.md
tests/            test_scope.py, test_parsers.py
scope.yaml        authorized-target allowlist (the safety gate)
docker-compose.yml + Dockerfile   one-command stack
```

## Repository checklist for the deliverable

- [x] Runs from one command (`docker compose up --build`) + this README
- [x] UI + Python + Kali scripts
- [x] Automatable-vs-not analysis with technical reasoning (`docs/automatable.md`)
- [x] Limitation proof scaffold (`docs/limitation-proof.md`) — add screenshot during the demo
- [x] Tests for the safety-critical scope gate and every parser
- [ ] Record the 5–10 min video and paste GitHub + video URLs into the group panel
