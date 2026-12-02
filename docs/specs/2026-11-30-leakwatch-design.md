# LeakWatch — Git History & Repository Secret-Leak Auditor Design

**Date:** 2026-11-30  
**Location:** `leakwatch/` (self-contained subfolder in `/Users/dhruv/cyber project`)  
**Status:** Ready for Approval

---

## 1. Intent & Why

In cybersecurity footprinting (Lab #05, Step 2: *Social Media & GitHub Code Leaks*), investigators discover that organizations routinely leak API keys, `.env` files, database credentials, and internal endpoints in public repositories. Even when a developer notices the mistake and deletes the secret in a later commit, the credential remains permanently recoverable in `.git` commit history (**"zombie secrets"**). Meanwhile, naive regex-only scanners overwhelm developers with false positives from lockfiles, test mocks, and sample documentation.

**LeakWatch** solves this with a passive, context-aware Git history and repository secret-leak auditor paired with an interactive SOC-style UI/UX dashboard. It audits both **local Git repositories** and **specific public GitHub repositories** (with an optional GitHub Org/User Repo Picker in the UI so you pick the exact repo you want), tracks whether a leaked secret is still live in `HEAD` or lurking as a zombie secret in past commits, classifies its blast radius, and generates actionable remediation playbooks without ever hitting third-party APIs to "test" stolen keys.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Dual Target Support (Single-Repo Precision):**
  - **Local Git Repositories & Directories:** Audit any local git repository path across its commit history (branches/tags up to a configurable `max_commits`) as well as uncommitted working-tree changes.
  - **Public GitHub Repositories (+ Org/User Repo Picker):** Audit any public GitHub repo URL (`https://github.com/owner/repo` or `owner/repo`) via isolated clone into `leakwatch/.cache/<scan_id>/` with automatic cleanup. In the UI, entering an org or username queries GitHub's REST API (`GET /api/v1/github/repos?owner=...`) so the user can pick the exact public repository they want to scan (with optional in-memory GitHub PAT for higher rate limits).
- **High-Precision Multi-Stage Detection Engine:**
  1. **Pre-filter:** Skip binary blobs, oversized files (`> 1 MB` default), lockfiles (`package-lock.json`, `yarn.lock`, `poetry.lock`, etc.), and dependency folders (`node_modules/`, `.venv/`, `dist/`).
  2. **Provider Signature + Entropy Analysis:** 25+ structured detectors (AWS keys, GitHub PATs, Stripe keys, Google/Gemini API keys, Slack tokens, JWT secrets, RSA/SSH/PGP private keys, DB connection URIs with passwords, sensitive `.env` assignments, internal/staging URLs) combined with Shannon entropy scoring on assigned secret values.
  3. **Context & AST False-Positive Filtering:** Inspect file path (`tests/`, `fixtures/`, `docs/`), Python AST / JSON / YAML / `.env` structure, and placeholder heuristics (`example`, `changeme`, `YOUR_KEY_HERE`, repeated characters) to assign a `confidence` (`HIGH`, `MEDIUM`, `LOW`) and suppress noise.
  4. **Accurate `HEAD`-First + Zombie-Secret Lifecycle Correlation:** Independently verify live secrets in `HEAD` and branch tips, and correlate additions/deletions across git commit history so findings are accurately classified as **`ACTIVE`**, **`ZOMBIE`**, or **`WORKING_TREE`**.
  5. **Blast Radius & Remediation Playbooks:** Map each rule to provider impact, mask secret previews safely in storage/UI, and generate exact remediation commands (`git filter-repo`, provider key rotation steps, and a standalone zero-dependency `pre-commit` hook script).
- **Interactive UI/UX Dashboard:** Live WebSocket scan telemetry, commit leak timeline, provider/severity breakdown, dense filterable findings table, slide-over diff & remediation inspector drawer, triage workflow (Open / False Positive / Resolved), JSON + standalone HTML audit report export, and a 1-click built-in synthetic demo repository so the tool works immediately out of the box.

### Non-Goals
- **No Active Secret Validation:** LeakWatch never sends discovered tokens to AWS, Stripe, GitHub, or any third-party service to verify if a key is currently active. All inspection is strictly passive.
- **No Destructive Git Rewriting:** LeakWatch never automatically rewrites history (`git filter-repo`) or force-pushes; it generates exact commands for the engineer to execute deliberately.
- **No Plaintext Secret Persistence:** SQLite stores a masked preview (e.g., `ghp_****************************a9f2`), SHA-256 fingerprint, commit metadata, and redacted diff line—never raw unmasked secret values on disk.

### Anti-Goals
- No noisy regex-only dumps where 80% of findings are UUIDs or `package-lock.json` integrity hashes.
- No blind multi-hundred-repo org sweeps that exhaust disk and GitHub's unauthenticated rate limit.
- No UI freezes on repositories with large git histories.
- No files created or modified outside `leakwatch/` in the parent workspace.

---

## 3. Architecture Approaches Considered

1. **Approach 1: Python Security Engine (FastAPI + async `git` CLI + SQLite) + React/TypeScript/Tailwind v4 + Animate-UI Dashboard *(Selected)***
   - *Why:* Python provides clean AST parsing, Shannon entropy math, structured rule packs, and async subprocess streaming of `git log`/`git rev-list`, while React 19 + TypeScript + Tailwind v4 + `@animate-ui/react` delivers a responsive, keyboard-accessible, animated SOC dashboard.
   - *Tradeoff:* Two toolchains (Python backend + Node/Vite frontend), unified via a single `leakwatch/start.sh` runner (backend serves the built static frontend on port `8001`).

2. **Approach 2: All-TypeScript Full-Stack (Next.js App Router + Node `simple-git` + SQLite)**
   - *Tradeoff:* Single language, but parsing Python/YAML/JSON ASTs and running heavy git diff pipelines inside Node requires careful worker-thread isolation and lacks Python's clean security-scripting ergonomics.

3. **Approach 3: Python CLI + Server-Rendered HTML/HTMX Viewer**
   - *Tradeoff:* Minimal build complexity, but lacks the fluid interactive triage drawer, live commit timeline, and component motion needed for a polished UI/UX dashboard.

---

## 4. System Architecture (Inside `leakwatch/`)

```text
leakwatch/
├── backend/
│   ├── __init__.py
│   ├── main.py                # FastAPI app, REST /api/v1/*, WebSocket /ws/scans/{id}, static UI mount
│   ├── config.py              # Settings, cache paths, limits, port (default 8001)
│   ├── models.py              # Pydantic v2 request/response & RFC 7807 error models
│   ├── db.py                  # SQLite persistence (scans, findings, suppressions)
│   ├── engine/
│   │   ├── __init__.py
│   │   ├── rules.py           # 25+ provider rules, blast-radius metadata, remediation templates
│   │   ├── entropy.py         # Shannon entropy & charset calculators
│   │   ├── context.py         # AST/JSON/YAML/.env context parser & false-positive scorer
│   │   ├── detector.py        # Line & blob analyzer returning masked Findings + SHA-256 fingerprints
│   │   ├── git_scanner.py     # Async git CLI runner (HEAD scan + history zombie tracking + working tree)
│   │   └── github_client.py   # GitHub REST API repo lookup/picker + isolated temp clone manager
│   └── reports.py             # JSON & self-contained HTML security audit report + standalone hook generator
├── frontend/
│   ├── package.json           # React 19, TypeScript, Vite, Tailwind v4, @animate-ui/react, motion, lucide-react
│   ├── src/
│   │   ├── styles/            # OLED dark tokens (Fira Sans + Fira Code), reduced-motion rules
│   │   ├── api/               # Typed REST + WebSocket client
│   │   ├── components/        # ScanLauncher (with GitHub Repo Picker), KpiStrip, CommitTimeline,
│   │   │                      # ProviderBreakdown, FindingsTable, FindingDrawer, HookGeneratorModal, EmptyState
│   │   └── App.tsx
├── scripts/
│   └── seed_demo_repo.py      # Generates deterministic synthetic git repo with active, zombie, and mock secrets
├── tests/                     # pytest unit, engine, API, and synthetic-repo integration tests
├── docs/
│   ├── specs/                 # This design document
│   └── plans/                 # Implementation plan
├── .cache/                    # Temporary cloned public GitHub repos (gitignored, auto-cleaned)
├── data/                      # SQLite database file leakwatch.db (gitignored)
├── requirements.txt
├── start.sh                   # One-command launcher (installs/uses venv, builds UI if needed, runs on :8001)
└── README.md
```

---

## 5. Detection Pipeline & Key Technical Calls

1. **Target Resolution (`POST /api/v1/scans`):**
   - Accepts `target_type`: `"local" | "github_repo" | "demo"`, `target`: path or repo URL/`owner/repo`, optional `github_token` (held in memory for that scan only, never persisted to SQLite), `max_commits` (default `500`, `0` = full history), and `include_low_confidence` flag.
   - For `"local"`, validates the directory exists and is a git repo (falling back to directory file scan if not initialized with `.git`).
   - For `"github_repo"`, validates repo via GitHub API (`httpx`), performs an isolated bare clone (`--depth={max_commits}` when `max_commits > 0`, full `--bare` when `max_commits == 0`) into `leakwatch/.cache/<scan_id>/`, scans, and removes the temp directory in a `finally` block.
   - For `"demo"`, ensures `leakwatch/.demo-repo` exists via `seed_demo_repo.py` (with synthetic active keys, deleted zombie `.env` keys in older commits, and intentional test-mock strings to demonstrate false-positive suppression).

2. **Accurate Multi-Branch & Window-Safe Lifecycle Correlation (`git_scanner.py`) *(Builder's Call)*:**
   - **Step A (`HEAD` & Live Branch Snapshot):** Independently of `max_commits`, scan every non-ignored blob in `HEAD` (via `git ls-tree -r --name-only HEAD` + `git show`) and any other branch tips (`git for-each-ref refs/heads`). This guarantees secrets introduced >500 commits ago that are still live are **never missed**.
   - **Step B (History Window Walk):** Stream `git log --all --reverse -n {max_commits} -p -U2 --no-color` to record `introduced_commit`, `author_name`, `author_email`, `introduced_at`, and `removed_commit`/`removed_at` events for each `(fingerprint, file_path)`.
   - **Step C (Working Tree Scan):** For `"local"` repos, inspect `git diff HEAD` plus untracked non-ignored files (`git ls-files --others --exclude-standard`).
   - **Step D (Ground-Truth Status Resolution):** Instead of inferring `ACTIVE` vs. `ZOMBIE` solely from interleaved `--all` diff order:
     - Uncommitted finding -> **`WORKING_TREE`**
     - Fingerprint still present in `HEAD` (or any live branch tip, recording `branch`) -> **`ACTIVE`**
     - Fingerprint absent from `HEAD` and all live branch tips (seen added & removed in history, or deleted in a diff within the history window) -> **`ZOMBIE`**

3. **Multi-Stage Line & Context Analyzer (`detector.py` + `context.py`):**
   - **Rule matching:** Evaluates compiled regex signatures (AWS `AKIA...`, GitHub `ghp_`/`github_pat_`, Stripe `sk_live_`, Google `AIza...`, Slack `xox[baprs]-`, Private Key PEM headers, DB URIs, generic secret assignments `api_key|secret|token|password = "..."`, high-entropy strings).
   - **Entropy check:** Calculates Shannon entropy (`H(X)`); generic assignments below `3.5` bits/char (or short placeholders) are downgraded/suppressed unless matched by a strict prefix rule.
   - **Context/AST check:** Checks file path (`test`, `spec`, `mock`, `fixture`, `docs`, `README`), AST variable/assignment context (for `.py`), key names (for `.json`, `.yaml`, `.env`), and known dummy values (`example`, `dummy`, `123456`, `changeme`, `xxxx`).
   - **Masking:** Replaces middle characters with `*`, keeping at most prefix (up to 4 chars) + suffix (4 chars), and computes `fingerprint = sha256(rule_id + ":" + raw_secret)[:24]`.

4. **Standalone Pre-Commit Hook (`GET /api/v1/hooks/pre-commit`) *(Builder's Call)*:**
   - Generates a **100% self-contained Python 3 script** (`?format=sh`, default) embedding LeakWatch's compiled regex patterns and Shannon entropy check so `.git/hooks/pre-commit` works offline with zero dependency on the LeakWatch server.
   - Also supports `?format=yaml` to download a matching `.pre-commit-config.yaml` entry (`repo: local`) pointing to that script.

5. **Live Telemetry & Persistence:**
   - Emits progress events over `WebSocket /ws/scans/{scan_id}` (`status`, `commits_scanned`, `total_commits`, `files_scanned`, `finding_discovered` preview) and persists results to SQLite (`scans`, `findings`, `suppressions`).
   - Existing `suppressions` (by `fingerprint`) automatically mark matching findings in future scans as `FALSE_POSITIVE` or `RESOLVED`.

---

## 6. REST & WebSocket API Contract (`/api/v1`)

All JSON errors follow **RFC 7807 Problem Details** (`type`, `title`, `status`, `detail`, `instance`).

| Method & Path | Purpose |
|---|---|
| `GET /api/v1/health` | Health status, `git` binary version, active scans count |
| `GET /api/v1/rules` | List built-in detection rules, categories, severity, blast radius |
| `GET /api/v1/github/repos` | List public repos for an org or user (`?owner=<name>`, tries `/orgs` then `/users`) for the Repo Picker |
| `POST /api/v1/scans` | Start a new scan (`local`, `github_repo`, `demo`); returns `202 Accepted` with `scan_id` |
| `GET /api/v1/scans` | List recent scans (pagination: `limit`, `offset`) |
| `GET /api/v1/scans/{scan_id}` | Scan summary, metrics, timeline buckets, provider breakdown |
| `POST /api/v1/scans/{scan_id}/cancel` | Cancel an in-progress scan |
| `DELETE /api/v1/scans/{scan_id}` | Delete a scan and its findings |
| `GET /api/v1/scans/{scan_id}/findings` | Filtered, paginated findings (`status`, `confidence`, `severity`, `provider`, `triage_state`, `q`) |
| `PATCH /api/v1/findings/{finding_id}` | Update triage state (`OPEN`, `FALSE_POSITIVE`, `RESOLVED`) and optionally persist suppression rule by fingerprint |
| `GET /api/v1/scans/{scan_id}/export` | Download audit report (`format=json` or `format=html`) |
| `GET /api/v1/hooks/pre-commit` | Download standalone pre-commit hook script (`format=sh`) or `.pre-commit-config.yaml` (`format=yaml`) |
| `WS /ws/scans/{scan_id}` | Real-time scan progress & live finding feed |

---

## 7. UI/UX Architecture & Visual System

LeakWatch separates **Explanation** and **Workload** into two cohesive routes unified by one high-craft visual world (light `#F4F4F5` bento outer frame, crisp `#FFFFFF` rounded section cards with micro-dot textures, `#09090B` dark anchors/sidebar/pills, and cobalt-indigo-cyan-lavender mesh gradients `#06093A → #2559ED → #4CC6EB → #C7B5F8`):

- **Visual Tokens:**
  - Outer Canvas: `#F4F4F5` | Surface Cards: `#FFFFFF` / `#FAFAFA` | Hairline Borders: `#E4E4E7`
  - Dark Anchors (Sidebar, Primary Pills, Code Blocks, Footer): `#09090B` (`#27272A` borders)
  - Text Primary: `#09090B` / `#27272A` | Muted Secondary: `#71717B` / `#A1A1AB`
  - Brand Accent: `#2559ED` | Semantic Status: `#DC2626` Active/Critical, `#F59E0B` Zombie/Warning, `#16A34A` Clean/Resolved, `#2559ED` Telemetry/Info
  - Typography: `Satoshi` (headings, UI labels, body) + `Fira Code` (SHAs, file paths, masked secrets, entropy, CLI commands, `tabular-nums`).

- **Route 1 — `/` Explainer Landing Page (Persuade & Educate):**
  1. **Floating Pill Navbar:** Brand mark, centered white nav pill (`Problem`, `Detection`, `Process`, `FAQs`), right `#09090B` `Open Auditor` CTA with dual-text hover slide-up.
  2. **Hero Bento Card:** Micro-dot grid + concentric watermark ring, oversized `Satoshi` headline with inline pill visual badges, concise subcopy, and `Run Live Demo` / `Open Auditor` CTAs.
  3. **Interactive Product Showcase Card:** Mesh gradient frame cradling a live-style preview of the `#09090B`-sidebar + `#FFFFFF`-canvas auditor with direct jump into `/auditor`.
  4. **Problem / Zombie Secret Explainer + Continuous Marquee + Impact/AST Split Cards + Detection Engine Pill Rows + Process Gradient Stepper + FAQ Accordions + Bottom Mesh CTA & Dark `#09090B` Footer.**

- **Route 2 — `/auditor` Workload Console (Operate Mode):**
  1. **`#09090B` Dark Sidebar:** `← Overview` link back to `/`, `+ New Scan` pill CTA, Audit History list, Pre-Commit Hook button, and 1-Click Demo button.
  2. **Main `#FFFFFF` / `#FAFAFA` Workspace:** Target header + Export JSON/HTML + Refresh, 4 KPI cards (`CountingNumber`), Commit Leak Timeline SVG + Provider Blast-Radius Breakdown, filterable Findings Explorer Table, Slide-Over Finding Inspector Drawer (`Context` + `Remediation` tabs with `CopyButton`), Scan Launcher Dialog (with GitHub Org/User Repo Picker), and Standalone Pre-Commit Hook Dialog.
- **Motion & Accessibility:**
  - Uses `@animate-ui/react` (`Tabs`, `Dialog`, `Tooltip`, `CountingNumber`, `CopyButton`) wrapped in `ReducedMotionConfig`.
  - Respects `prefers-reduced-motion`, WCAG AA contrast, visible `:focus-visible` rings, `aria-label` on icon buttons, full keyboard navigation.

---

## 8. Decisions Left to the Builder

- Exact lightweight SVG charting implementation so bundle stays fast and matches OLED tokens cleanly.
- Exact regex tuning and unit-test benchmark corpus across all 25+ provider rules.
- Port override handling in `start.sh` via `LEAKWATCH_PORT` (default `8001`).
