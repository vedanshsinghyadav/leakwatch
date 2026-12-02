# LeakWatch — Git Secret Lifecycle & Zombie Exposure Auditor

**Live Website:** <https://leakwatch-mu.vercel.app>  
**Auditor Dashboard:** <https://leakwatch-mu.vercel.app/auditor>

**LeakWatch** is a passive Git history and secret-lifecycle auditor paired with an interactive React + FastAPI workspace. It inspects live repository tips and full `.git` commit history to separate active credential leaks from deleted **zombie secrets** trapped in past commits—without ever calling third-party APIs or storing plaintext secrets.

---

## Why LeakWatch

Deleting a `.env` file or hardcoded API key in a follow-up commit removes it from `HEAD`, yet the credential remains recoverable in `.git` commit history as a **zombie secret**. At the same time, basic regex scanners drown teams in false positives from test fixtures, lockfiles, and `os.getenv(...)` calls.

LeakWatch solves both:
1. **3-State Lifecycle Classification:** Correlates `HEAD` / live branch snapshots with commit diff history to classify exposures as **`ACTIVE`**, **`ZOMBIE`**, or uncommitted **`WORKING_TREE`**.
2. **3-Stage Detection Engine:** Combines **30 built-in provider rules** with **Shannon entropy (randomness)** thresholds and **Python AST + YAML/JSON/path context scoring** to suppress test fixtures, templates, and documentation samples.
3. **Zero-Plaintext Passive Security:** Masks every finding in memory (`prefix****suffix`) and stores only a 24-character SHA-256 fingerprint (`sha256(rule_id + ":" + raw_secret)[:24]`), redacted snippet, and metadata in SQLite.

---

## Key Features

- **3 Scan Targets (`POST /api/v1/scans`):**
  - **1-Click Demo Audit:** Seeds a deterministic 6-commit repository (`.demo-repo`) illustrating active keys in `HEAD`, zombie secrets deleted in commit history, and downgraded test fixtures.
  - **Public GitHub Repo Picker:** Queries `GET /api/v1/github/repos?owner=<name>`, shallow-clones isolated repositories into `.cache/<scan_id>/`, and deletes clones in `finally` (optional GitHub PAT stays strictly in memory and is scrubbed from logs/errors).
  - **Local Repository / Directory:** Audits `HEAD`, all live branches, commit history (`max_commits`), and optional uncommitted working-tree changes (falling back cleanly on non-Git folders).
- **36 Built-In Detection Rules (`backend/engine/rules.py`):**
  - Covers **Cloud IAM** (AWS `AKIA*` & Secret Keys, GCP, Azure, DigitalOcean, Vault, Supabase, Vercel), **VCS & Registries** (GitHub PAT/App, GitLab, npm, PyPI, Linear, Notion), **AI APIs** (Google/Gemini, OpenAI, Anthropic, Hugging Face, Groq), **Payments & Comms** (Stripe, Slack, Discord, Twilio, SendGrid, Resend), **Crypto & Auth** (PEM private keys, JWTs, Bearer headers), **Databases & Config** (Postgres/MySQL/Mongo/Redis URIs, `.env` secrets, internal/staging URLs), and generic high-entropy secrets.
- **Interactive Auditor Workspace (`/auditor`):**
  - **Overview:** 4-card KPI strip, Commit Leak Activity bar chart (`Introduced` vs. `Removed`), Exposure Breakdown donut (`Lifecycle` / `Provider` toggle), `Priority Exposures`, and `Provider Blast Radius`.
  - **Findings Explorer:** Filter by lifecycle, confidence, provider, or search query; click any item for the slide-over **Inspector Drawer** (`Context & Lifecycle` + `Remediation & Triage`, `Randomness` score, `git filter-repo` purge command, rotation steps, and fingerprint suppression).
  - **Timeline & Rules:** Commit attribution chronology plus the searchable catalog of all 30 built-in rules.
- **Reports & Prevention:**
  - Export audit findings as **JSON**, **CSV**, **SARIF 2.1.0** (for GitHub Code Scanning / VS Code), or standalone XSS-escaped **HTML** reports (`GET /api/v1/scans/{scan_id}/export`).
  - Generate a zero-dependency Python 3 **Pre-Commit Hook** (`.git/hooks/leakwatch-pre-commit.py` or `.pre-commit-config.yaml`) via `GET /api/v1/hooks/pre-commit` to block secrets before commit.
  - Automated CI workflow in `.github/workflows/ci.yml` running backend `pytest` and frontend `npm run build`.

---

## Tech Stack & Architecture

- **Frontend:** React 19, TypeScript (strict), Vite 6, Tailwind CSS v4, `motion/react`, `@animate-ui/react`, `lucide-react`
- **Backend:** FastAPI (`/api/v1/*` with RFC 7807 Problem Details + `/ws/scans/{scan_id}` WebSockets), async `git` subprocess engine, `httpx`, SQLite (`WAL` mode)
- **Container Deployment:** Multi-stage [Dockerfile.vercel](Dockerfile.vercel) (Node `22-alpine` frontend build + Python `3.12-slim` with `git` CLI & Uvicorn) deployed to <https://leakwatch-mu.vercel.app>

```text
.
├── backend/
│   ├── main.py             # FastAPI REST API, WebSocket telemetry, SPA mount
│   ├── config.py           # Settings, runtime paths (/tmp/leakwatch on Vercel)
│   ├── models.py           # Pydantic v2 schemas & RFC 7807 Problem Details
│   ├── db.py               # SQLite store (scans, findings, fingerprint suppressions)
│   ├── reports.py          # JSON/HTML audit exports & pre-commit hook generator
│   └── engine/
│       ├── rules.py        # 30 provider rules, blast radius, rotation playbooks
│       ├── entropy.py      # Shannon entropy & placeholder heuristics
│       ├── context.py      # Python AST / JSON / YAML / .env / test-path scorer
│       ├── detector.py     # File filters, masking, SHA-256 fingerprinting
│       ├── git_scanner.py  # HEAD-first + history zombie correlation scanner
│       └── github_client.py# GitHub repo picker & isolated temp clone manager
├── frontend/               # React 19 + Vite + TypeScript dashboard & landing page
├── scripts/
│   └── seed_demo_repo.py   # Deterministic 6-commit demo repo generator
├── tests/                  # 47 automated pytest unit, engine, and API tests
├── Dockerfile.vercel       # Multi-stage container image for Vercel deployment
├── requirements.txt
└── start.sh                # One-command local setup & launcher
```

---

## Local Quick Start

```bash
# Linux / macOS
./start.sh
```

```powershell
# Windows PowerShell
.\start.ps1
```

Open **http://127.0.0.1:8001** in your browser, or visit the deployed web app at **<https://leakwatch-mu.vercel.app>**.

### Useful Commands

```bash
# Force dependency refresh and frontend rebuild
./start.sh --rebuild

# Run on a custom port
LEAKWATCH_PORT=8085 ./start.sh

# Run full backend & engine test suite (47 tests)
.venv/bin/pytest -v
```

### Development Mode (Frontend Hot Reload)

```bash
# Terminal 1 — FastAPI backend on :8001
.venv/bin/uvicorn backend.main:app --reload --host 127.0.0.1 --port 8001

# Terminal 2 — Vite dev server on :5173 (proxies /api and /ws to :8001)
cd frontend && npm run dev
```

---

## API Summary (`/api/v1`)

All error responses follow **RFC 7807 Problem Details** (`type`, `title`, `status`, `detail`, `instance`).

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/health` | Service health, `git` CLI version, active scans count |
| `GET /api/v1/rules` | Catalog of all 30 built-in detection rules & remediation playbooks |
| `GET /api/v1/github/repos?owner=<name>` | List public GitHub repos for an org or user |
| `POST /api/v1/scans` | Start a scan (`local`, `github_repo`, `demo`) — returns `202` |
| `GET /api/v1/scans` | List recent scans |
| `GET /api/v1/scans/{scan_id}` | Scan summary, KPI counters, timeline, provider breakdown |
| `POST /api/v1/scans/{scan_id}/cancel` | Cancel an active scan |
| `DELETE /api/v1/scans/{scan_id}` | Delete a scan and its findings |
| `GET /api/v1/scans/{scan_id}/findings` | Filtered, paginated findings |
| `PATCH /api/v1/findings/{finding_id}` | Update triage state (`OPEN`, `RESOLVED`, `FALSE_POSITIVE`, `ACKNOWLEDGED`) |
| `GET /api/v1/scans/{scan_id}/export?format=json\|html\|csv\|sarif` | Download JSON, HTML, CSV, or SARIF 2.1.0 audit report |
| `GET /api/v1/hooks/pre-commit?format=sh\|yaml` | Download standalone Python `pre-commit` script or YAML config |
| `WS /ws/scans/{scan_id}` | Real-time scan telemetry & completion events |
