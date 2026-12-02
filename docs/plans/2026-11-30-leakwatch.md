# LeakWatch Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build **LeakWatch**, a self-contained local and public-GitHub git history & secret-leak auditor with an OLED-dark React/Animate-UI SOC dashboard inside `leakwatch/`.

**Architecture:** A FastAPI backend orchestrates an async `git` CLI detection pipeline (`HEAD`-first snapshot + `git log` history zombie-secret correlation + working-tree check + Python AST/context false-positive suppression), persists masked findings and fingerprint suppressions in SQLite, and streams live progress over WebSocket to a React 19 + TypeScript + Tailwind v4 + `@animate-ui/react` dashboard served behind `leakwatch/start.sh` on port `8001`.

**Tech Stack:** Python 3.10+, FastAPI, Uvicorn, Pydantic v2, httpx, pytest, pytest-asyncio, SQLite3 (`stdlib`), React 19, TypeScript, Vite 6, Tailwind CSS v4, `@animate-ui/react`, `motion`, `lucide-react`.

**Spec:** `leakwatch/docs/specs/2026-11-30-leakwatch-design.md`

---

## Global Constraints

- Everything (code, docs, tests, cache, SQLite DB, frontend, start script) lives inside `leakwatch/` in `/Users/dhruv/cyber project`. Zero files modified outside `leakwatch/`.
- Default port: `8001` (overridable via `LEAKWATCH_PORT`).
- Strict passive auditing: never send discovered secrets to third-party APIs; never rewrite user git history automatically.
- Never persist plaintext secrets in SQLite, JSON/HTML reports, logs, or WebSocket payloads—store masked preview + 24-char SHA-256 fingerprint only.
- Optional `github_token` is held in memory for a single scan/request only and never written to SQLite or logs.
- All API errors follow RFC 7807 (`type`, `title`, `status`, `detail`, `instance`).
- Default `max_commits = 500` (`0` = full history); default `max_blob_bytes = 1_048_576` (1 MB); skip binary files, lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Cargo.lock`), and vendor directories (`node_modules/`, `.venv/`, `dist/`, `build/`).
- UI uses OLED dark tokens (`#020617` canvas, `#0E1223` surface, `#0F172A` drawer, `#334155` border, `#DC2626` active/critical, `#F59E0B` zombie/warning, `#16A34A` clean/resolved, `#38BDF8` telemetry), `Fira Sans` + `Fira Code`, and `@animate-ui/react` wrapped in `ReducedMotionConfig` (`150–250ms` transitions, no bounce on dense tables).

## Review Focus

1. **Non-git directory passed as `local` target:** Scanner must fall back cleanly to walking non-ignored files in the directory as `WORKING_TREE` findings instead of crashing on `git ls-tree`.
2. **Binary files, oversized minified assets (`>1 MB`), and lockfiles:** Pre-filter must skip them before regex/entropy evaluation so large repos don't stall or flood with lockfile integrity hashes.
3. **GitHub API 403 rate-limit / 404 missing repo or owner:** Must return structured RFC 7807 errors (`404`/`429`/`502`), never a raw 500 stacktrace, and guarantee temp `.cache/<scan_id>` cleanup in `finally`.
4. **Short or edge-case secret masking:** Secrets `<= 8` chars must still mask safely (e.g. `****`) without slicing bugs or leaking raw characters in storage/UI.
5. **In-flight scan cancellation (`POST /api/v1/scans/{scan_id}/cancel`):** Must terminate any active `git` subprocess, set scan status to `CANCELLED`, emit final WebSocket status, and delete temp clones.

---

## Task 1: Project Scaffold, Config, Entropy & Detection Rules

**Files:**
- Create: `leakwatch/requirements.txt`
- Create: `leakwatch/backend/__init__.py`
- Create: `leakwatch/backend/config.py`
- Create: `leakwatch/backend/engine/__init__.py`
- Create: `leakwatch/backend/engine/entropy.py`
- Create: `leakwatch/backend/engine/rules.py`
- Create: `leakwatch/tests/__init__.py`
- Create: `leakwatch/tests/test_rules_entropy.py`

**Interfaces:**
- Produces:
  - `Settings` dataclass & `get_settings() -> Settings` in `backend/config.py`
  - `shannon_entropy(data: str) -> float` and `looks_like_placeholder(value: str) -> bool` in `backend/engine/entropy.py`
  - `DetectionRule` dataclass (`rule_id`, `name`, `category`, `provider`, `severity`, `blast_radius`, `pattern`, `secret_group`, `min_entropy`, `remediation_steps`, `docs_url`), `RULES: tuple[DetectionRule, ...]`, `get_rules_catalog() -> list[dict]` in `backend/engine/rules.py`

- [ ] **Step 1: Create `leakwatch/requirements.txt`, `backend/__init__.py`, `backend/config.py`, `backend/engine/__init__.py`, `tests/__init__.py`**

`requirements.txt` pins `fastapi>=0.115,<1.0`, `uvicorn[standard]>=0.30,<1.0`, `httpx>=0.27,<1.0`, `pydantic>=2.7,<3.0`, `pyyaml>=6.0,<7.0`, `pytest>=8.0,<10.0`, `pytest-asyncio>=0.23,<2.0`.
`config.py` defines `Settings` with `base_dir`, `db_path` (`leakwatch/data/leakwatch.db`), `cache_dir` (`leakwatch/.cache`), `demo_repo_dir` (`leakwatch/.demo-repo`), `frontend_dist_dir` (`leakwatch/frontend/dist`), `port` (`int(os.getenv("LEAKWATCH_PORT", "8001"))`), `default_max_commits = 500`, `max_blob_bytes = 1_048_576`, `ignored_filenames`, and `ignored_dirs`.

- [ ] **Step 2: Write failing tests in `leakwatch/tests/test_rules_entropy.py`**

```python
from backend.engine.entropy import shannon_entropy, looks_like_placeholder
from backend.engine.rules import RULES, get_rules_catalog

def test_shannon_entropy_distinguishes_random_from_repeated():
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert shannon_entropy("xK9#mP2$vL8qZ4!wR7nB") > 3.8

def test_placeholder_detection():
    assert looks_like_placeholder("YOUR_API_KEY_HERE") is True
    assert looks_like_placeholder("changeme123") is True
    assert looks_like_placeholder("AKIAIOSFODNN7EXAMPLE") is True
    assert looks_like_placeholder("9fK2mP8xQ4wL7vN3rT6z") is False

def test_rules_catalog_has_25_plus_unique_rules():
    assert len(RULES) >= 25
    ids = [r.rule_id for r in RULES]
    assert len(ids) == len(set(ids))
    catalog = get_rules_catalog()
    assert all({"rule_id", "name", "provider", "severity", "blast_radius", "remediation_steps"} <= item.keys() for item in catalog)
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `cd leakwatch && pytest tests/test_rules_entropy.py -v`
Expected: FAIL with `ModuleNotFoundError`.

- [ ] **Step 4: Implement `backend/engine/entropy.py` and `backend/engine/rules.py`**

`entropy.py` implements Shannon entropy $H(X) = -\sum p_i \log_2(p_i)$ and placeholder heuristic checking common dummy markers (`example`, `changeme`, `dummy`, `test_key`, `your_`, `placeholder`, `xxxx`, `0000`, `123456`).
`rules.py` implements 26+ compiled regex rules spanning Cloud IAM (AWS Access Key ID, AWS Secret Key assignment, GCP Service Account private_key_id, Azure Client Secret), VCS/CI (GitHub PAT `ghp_`, Fine-Grained `github_pat_`, GitLab `glpat-`, npm token), AI/API Keys (Google/Gemini `AIza`, OpenAI `sk-proj-`/`sk-`, Anthropic `sk-ant-`, HuggingFace `hf_`), Payments/Comms (Stripe `sk_live_`/`rk_live_`, Slack `xox[baprs]-`, Discord bot token, Twilio `SK`, SendGrid `SG.`), Crypto/Auth (RSA/EC/OPENSSH/PGP Private Key headers, JWT token/signing secret, Bearer token assignment), Databases/Infra (Postgres/MySQL/Mongo/Redis URI with embedded password, `.env` sensitive key assignment, internal/staging URL with credentials or `.internal`/`.corp` host), and High-Entropy Generic Secret Assignment.

- [ ] **Step 5: Run tests to verify pass**

Run: `cd leakwatch && pytest tests/test_rules_entropy.py -v`
Expected: PASS (3 passed).

---

## Task 2: Context/AST False-Positive Scorer & Detector

**Files:**
- Create: `leakwatch/backend/engine/context.py`
- Create: `leakwatch/backend/engine/detector.py`
- Create: `leakwatch/tests/test_detector_context.py`

**Interfaces:**
- Consumes: `RULES`, `DetectionRule`, `shannon_entropy`, `looks_like_placeholder`, `Settings`
- Produces:
  - `ContextAssessment` dataclass (`confidence: Literal["HIGH", "MEDIUM", "LOW"]`, `reason: str`, `suppress_by_default: bool`)
  - `assess_context(file_path: str, line: str, raw_secret: str, rule: DetectionRule, file_content: str | None = None) -> ContextAssessment` in `backend/engine/context.py`
  - `mask_secret(raw_secret: str) -> str`, `secret_fingerprint(rule_id: str, raw_secret: str) -> str`, `should_skip_path(file_path: str, settings: Settings) -> bool`, `is_binary_bytes(data: bytes) -> bool`, `DetectionMatch` dataclass, `scan_text_lines(file_path: str, text: str, include_low_confidence: bool = False) -> list[DetectionMatch]` in `backend/engine/detector.py`

- [ ] **Step 1: Write failing tests in `leakwatch/tests/test_detector_context.py`**

Cover:
- Real-looking AWS/GitHub/Stripe/DB URI detection returns `HIGH` confidence, masked preview (never containing the full raw secret), and deterministic 24-char hex `fingerprint`.
- Short secret masking (`mask_secret("abc123")` -> `"******"`, `mask_secret("ghp_1234567890abcdef")` -> `"ghp_************cdef"`).
- Test fixture / mock suppression: a Stripe/generic key inside `tests/test_payments.py` or assigned to `DUMMY_KEY = "sk_live_example_placeholder"` gets downgraded to `LOW` with descriptive `reason`.
- Python AST context: `os.environ.get("AWS_SECRET_ACCESS_KEY")` or type annotations / docstrings do NOT trigger false positives, whereas `API_SECRET = "real_random_9kLmP4xQ8zR2vN7w"` triggers `MEDIUM`/`HIGH`.
- Path filtering: `package-lock.json`, `node_modules/foo/bar.js`, `.png` binary bytes are skipped.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd leakwatch && pytest tests/test_detector_context.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `backend/engine/context.py` and `backend/engine/detector.py`**

`context.py` inspects path segments (`test`, `tests`, `__tests__`, `spec`, `mock`, `fixture`, `docs`, `example`), checks Python `ast.parse` (when `.py` parses cleanly) to distinguish real string-literal assignments vs. `os.getenv`/`os.environ.get`/docstrings/comments, parses `.env`/YAML/JSON key contexts, and explains the confidence reason in plain English.
`detector.py` enforces `should_skip_path` and `is_binary_bytes`, extracts rule matches line-by-line, enforces `rule.min_entropy`, masks secrets safely (`<= 8` chars -> all `*`; longer -> up to 4 prefix + `*` + 4 suffix, guaranteeing middle hidden), builds redacted 3-line diff/code context, and attaches `fingerprint = sha256(f"{rule.rule_id}:{raw_secret}").hexdigest()[:24]`.

- [ ] **Step 4: Run tests to verify pass**

Run: `cd leakwatch && pytest tests/test_detector_context.py -v`
Expected: PASS.

---

## Task 3: Async Git History, `HEAD`-First & Zombie-Secret Scanner + Demo Repo Seeder

**Files:**
- Create: `leakwatch/scripts/seed_demo_repo.py`
- Create: `leakwatch/backend/engine/git_scanner.py`
- Create: `leakwatch/tests/test_git_scanner.py`

**Interfaces:**
- Consumes: `scan_text_lines`, `should_skip_path`, `is_binary_bytes`, `DetectionMatch`, `Settings`
- Produces:
  - `seed_demo_repo(target_dir: Path) -> Path` in `scripts/seed_demo_repo.py`
  - `ScanFindingRecord`, `ScanProgressEvent`, `ScanResult` dataclasses and `async def scan_repository(repo_path: Path, max_commits: int = 500, include_low_confidence: bool = False, scan_working_tree: bool = True, repository_label: str = "", cancel_event: asyncio.Event | None = None, on_progress: Callable[[ScanProgressEvent], Awaitable[None]] | None = None) -> ScanResult` in `backend/engine/git_scanner.py`

- [ ] **Step 1: Implement `scripts/seed_demo_repo.py` & write failing tests in `leakwatch/tests/test_git_scanner.py`**

`seed_demo_repo.py` creates a deterministic synthetic git repo with 6 commits:
- Commit 1: Initial `README.md` + `tests/test_auth.py` with intentional dummy/mock keys (`YOUR_API_KEY_HERE`, `test_secret_example`).
- Commit 2: `.env` containing synthetic AWS key (`AKIA...`) and Postgres DB URI (`postgres://admin:S3cr3tPass99@db.internal:5432/prod`).
- Commit 3: `src/payments.py` adding a Stripe-format test/synthetic key (`sk_live_...`) + GitHub token (`ghp_...`).
- Commit 4: Developer deletes `.env` (`git rm .env`) and removes the GitHub token from `src/payments.py` — creating **Zombie Secrets** in git history while `src/payments.py` still holds an **Active** key!
- Commit 5: Adds `config/staging.yml` with internal endpoint & JWT secret (`ACTIVE` in `HEAD`).
- Optional uncommitted working-tree file or test-case validation in `test_git_scanner.py`.

Tests in `test_git_scanner.py`:
- `test_demo_repo_detects_active_and_zombie_accurately`: verifies `.env` secrets are marked `ZOMBIE` with both `introduced_commit` and `removed_commit`, active `HEAD` secrets are marked `ACTIVE`, and mock strings in `tests/test_auth.py` are suppressed when `include_low_confidence=False`.
- `test_head_secret_older_than_max_commits_is_still_active`: creates a repo with 8 commits where commit #1 has an active secret untouched until commit #8, scans with `max_commits=3`, and verifies the live secret is STILL reported as `ACTIVE` (proving `HEAD`-first scan works independently of `max_commits`).
- `test_non_git_directory_falls_back_to_working_tree_scan`: scans a plain temp folder without `.git` and returns `WORKING_TREE` findings cleanly.
- `test_cancel_event_aborts_scan_cleanly`: triggers `cancel_event` and verifies `asyncio.CancelledError` or `cancelled=True` result without hanging subprocesses.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd leakwatch && pytest tests/test_git_scanner.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `backend/engine/git_scanner.py`**

- Runs async `git` subprocesses (`asyncio.create_subprocess_exec`) and kills child process immediately if `cancel_event.is_set()`.
- Checks if `.git` (or bare `HEAD` + `objects/`) exists; if not, walks non-ignored local directory files and classifies findings as `WORKING_TREE`.
- Step A (`HEAD` + branch tips): runs `git for-each-ref --format=%(refname:short) refs/heads` + `git ls-tree -r --name-only <ref>` and inspects each non-skipped blob via `git show <ref>:<path>`, building a ground-truth map of live `(fingerprint, file_path)` -> branch names.
- Step B (history window): streams `git log --all --reverse -n {max_commits} --format=... -p -U2 --no-color` (if `max_commits > 0`, else no `-n`) tracking `+` additions and `-` removals per `(fingerprint, file_path)`.
- Step C (working tree, when `scan_working_tree=True` and not bare): runs `git diff HEAD` and scans untracked non-ignored files via `git ls-files --others --exclude-standard`.
- Step D (reconciliation): sets `status = "WORKING_TREE"` for working-tree findings, `"ACTIVE"` if fingerprint is in `HEAD` or live branch tips, `"ZOMBIE"` otherwise; collects commit timeline buckets for the dashboard chart.

- [ ] **Step 4: Run tests to verify pass**

Run: `cd leakwatch && pytest tests/test_git_scanner.py -v`
Expected: PASS (4 passed).

---

## Task 4: GitHub REST API Client & Isolated Temp Clone Manager

**Files:**
- Create: `leakwatch/backend/engine/github_client.py`
- Create: `leakwatch/tests/test_github_client.py`

**Interfaces:**
- Consumes: `Settings`
- Produces:
  - `GitHubRepoInfo` dataclass (`full_name`, `description`, `html_url`, `clone_url`, `default_branch`, `stars`, `updated_at`, `is_fork`, `archived`)
  - `GitHubApiError` exception (`status_code`, `title`, `detail`)
  - `parse_github_repo(value: str) -> tuple[str, str]`
  - `async def list_owner_repos(owner: str, token: str | None = None, transport: httpx.AsyncBaseTransport | None = None) -> list[GitHubRepoInfo]`
  - `async def fetch_repo_info(owner: str, repo: str, token: str | None = None, transport: httpx.AsyncBaseTransport | None = None) -> GitHubRepoInfo`
  - `async def clone_public_repo(clone_url: str, dest_dir: Path, max_commits: int = 500, token: str | None = None, cancel_event: asyncio.Event | None = None) -> Path`

- [ ] **Step 1: Write failing tests in `leakwatch/tests/test_github_client.py`**

Using `httpx.MockTransport` (hermetic, zero network calls):
- `test_parse_github_repo_variants`: handles `owner/repo`, `https://github.com/owner/repo`, `https://github.com/owner/repo.git`, and rejects invalid inputs with `ValueError`.
- `test_list_owner_repos_falls_back_from_orgs_to_users`: returns 404 on `/orgs/dhruv/repos`, succeeds on `/users/dhruv/repos`, filters/maps `GitHubRepoInfo`.
- `test_github_rate_limit_raises_structured_error`: 403 rate-limit response raises `GitHubApiError(status_code=429, ...)` with clear detail.
- `test_clone_public_repo_uses_depth_and_handles_local_file_remote`: tests `clone_public_repo` against a local bare/demo git repo path (`file://...`) with `max_commits=2` and verifies cleanup pattern.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd leakwatch && pytest tests/test_github_client.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `backend/engine/github_client.py`**

Implement URL/slug parser, `httpx.AsyncClient` queries with `Accept: application/vnd.github+json` and optional `Authorization: Bearer {token}` (never logged), clean 403 rate-limit / 404 mapping, and `git clone --bare [--depth=N]` subprocess execution with `GIT_TERMINAL_PROMPT=0` so private/nonexistent URLs fail fast instead of hanging for credentials.

- [ ] **Step 4: Run tests to verify pass**

Run: `cd leakwatch && pytest tests/test_github_client.py -v`
Expected: PASS.

---

## Task 5: SQLite Persistence, Report Exporter & Standalone Pre-Commit Hook

**Files:**
- Create: `leakwatch/backend/db.py`
- Create: `leakwatch/backend/reports.py`
- Create: `leakwatch/tests/test_db_reports.py`

**Interfaces:**
- Consumes: `ScanResult`, `ScanFindingRecord`, `RULES`
- Produces:
  - `Database` class in `backend/db.py` (`init_schema()`, `create_scan()`, `update_scan_completion()`, `insert_findings()`, `list_scans()`, `get_scan()`, `delete_scan()`, `list_findings()`, `update_finding_triage()`, `list_suppressions()`)
  - `render_json_report(scan: dict, findings: list[dict]) -> str`, `render_html_report(scan: dict, findings: list[dict]) -> str`, `render_precommit_script() -> str`, `render_precommit_yaml() -> str` in `backend/reports.py`

- [ ] **Step 1: Write failing tests in `leakwatch/tests/test_db_reports.py`**

Cover:
- Schema creation & CRUD roundtrip for scans and findings (`SQLite` temp file).
- Triage & suppression persistence: marking finding `FALSE_POSITIVE` with `persist_suppression=True` inserts `suppressions(fingerprint, triage_state)` and automatically applies `FALSE_POSITIVE` to matching `fingerprint` in a subsequent `insert_findings()` call.
- `render_html_report` produces valid standalone HTML escaping untrusted commit messages/file paths (`<script>` XSS-safe) and containing no unmasked secrets.
- `render_precommit_script()` produces syntactically valid Python (`ast.parse` passes) that exits non-zero on a staged `.env` secret and exits `0` on clean code.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd leakwatch && pytest tests/test_db_reports.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `backend/db.py` and `backend/reports.py`**

`db.py` uses `sqlite3` with WAL mode, indexed columns (`scan_id`, `fingerprint`, `status`, `severity`, `confidence`), and safe parameterized queries.
`reports.py` renders formatted JSON, dark-themed self-contained HTML security audit report (`html.escape` on all dynamic values), standalone Python 3 pre-commit hook script embedding `RULES` patterns + Shannon entropy, and `.pre-commit-config.yaml`.

- [ ] **Step 4: Run tests to verify pass**

Run: `cd leakwatch && pytest tests/test_db_reports.py -v`
Expected: PASS.

---

## Task 6: FastAPI REST API & WebSocket Live Telemetry

**Files:**
- Create: `leakwatch/backend/models.py`
- Create: `leakwatch/backend/main.py`
- Create: `leakwatch/tests/test_api.py`

**Interfaces:**
- Consumes: `Settings`, `Database`, `scan_repository`, `seed_demo_repo`, `list_owner_repos`, `fetch_repo_info`, `clone_public_repo`, `get_rules_catalog`, `render_*`
- Produces:
  - FastAPI `app` (and `create_app(settings: Settings | None = None) -> FastAPI` factory for hermetic test isolation)
  - All `/api/v1/*` endpoints and `/ws/scans/{scan_id}` WebSocket endpoint per design spec Section 6.

- [ ] **Step 1: Write failing tests in `leakwatch/tests/test_api.py`**

Using FastAPI `TestClient` with temp DB/cache:
- `GET /api/v1/health` returns `200` with `git_version`.
- `GET /api/v1/rules` returns 25+ rules.
- `POST /api/v1/scans` with `{"target_type": "demo", "target": "demo"}` returns `202` with `scan_id`, completes background scan, and `GET /api/v1/scans/{scan_id}/findings` returns both `ACTIVE` and `ZOMBIE` findings.
- `POST /api/v1/scans` with nonexistent local path returns `400` RFC 7807 Problem Detail (`type`, `title`, `status`, `detail`, `instance`).
- `PATCH /api/v1/findings/{finding_id}` updates triage state to `FALSE_POSITIVE`.
- `GET /api/v1/scans/{scan_id}/export?format=html` and `?format=json` return `200` with download headers.
- `GET /api/v1/hooks/pre-commit?format=sh` and `?format=yaml` return `200`.
- `POST /api/v1/scans/{scan_id}/cancel` cancels cleanly.
- `WebSocket /ws/scans/{scan_id}` streams progress/completion snapshot.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd leakwatch && pytest tests/test_api.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `backend/models.py` and `backend/main.py`**

Implement Pydantic v2 request/response schemas, RFC 7807 exception handler, background task registry (`asyncio.Task` + `asyncio.Event` per active scan + WebSocket subscriber broadcast), isolated temp `.cache/<scan_id>` cleanup in `finally` for `github_repo` scans, and static SPA mount when `frontend/dist` exists.

- [ ] **Step 4: Run tests to verify pass**

Run: `cd leakwatch && pytest tests/test_api.py -v`
Expected: PASS.

---

## Task 7: OLED Dark UI/UX Dashboard, `start.sh` & `README.md`

**Files:**
- Create: `leakwatch/frontend/package.json`
- Create: `leakwatch/frontend/index.html`
- Create: `leakwatch/frontend/vite.config.ts`
- Create: `leakwatch/frontend/tsconfig.json`
- Create: `leakwatch/frontend/src/styles/tokens.css`
- Create: `leakwatch/frontend/src/api/client.ts`
- Create: `leakwatch/frontend/src/types/leakwatch.ts`
- Create: `leakwatch/frontend/src/components/ScanLauncherDialog.tsx`
- Create: `leakwatch/frontend/src/components/ScanHistoryRail.tsx`
- Create: `leakwatch/frontend/src/components/KpiStrip.tsx`
- Create: `leakwatch/frontend/src/components/CommitTimelineChart.tsx`
- Create: `leakwatch/frontend/src/components/ProviderBreakdown.tsx`
- Create: `leakwatch/frontend/src/components/FindingsTable.tsx`
- Create: `leakwatch/frontend/src/components/FindingDrawer.tsx`
- Create: `leakwatch/frontend/src/components/HookGeneratorDialog.tsx`
- Create: `leakwatch/frontend/src/components/EmptyState.tsx`
- Create: `leakwatch/frontend/src/App.tsx`
- Create: `leakwatch/frontend/src/main.tsx`
- Create: `leakwatch/start.sh`
- Create: `leakwatch/README.md`

**Interfaces:**
- Consumes: `/api/v1/*` and `/ws/scans/{scan_id}` from Task 6

- [ ] **Step 1: Scaffold frontend project and install packages**

Initialize `leakwatch/frontend` with Vite + React 19 + TypeScript + Tailwind CSS v4 + `@tailwindcss/vite` + `lucide-react` + `@animate-ui/react` + `motion` (note: check compatibility and install `@animate-ui/react` & `motion` with `npm install`, respecting `animate-ui` skill rules). Configure `vite.config.ts` proxy for `/api` and `/ws` to `http://127.0.0.1:8001` during dev.

- [ ] **Step 2: Implement OLED Dark Design Tokens & Typography (`index.html`, `src/styles/tokens.css`)**

Load `Fira Sans` and `Fira Code` fonts, define CSS variables (`#020617`, `#0E1223`, `#0F172A`, `#334155`, `#DC2626`, `#F59E0B`, `#16A34A`, `#38BDF8`), accessible focus-visible rings, and `prefers-reduced-motion` support. Wrap app root in `ReducedMotionConfig` from `@animate-ui/react/utils/motion`.

- [ ] **Step 3: Implement typed API & WebSocket client (`src/types/leakwatch.ts`, `src/api/client.ts`)**

Typed helpers for health, rules, GitHub org/user repo picker, scan launch/list/detail/cancel/delete, findings filtering, triage update, report export URLs, pre-commit hook fetch, and resilient WebSocket subscription.

- [ ] **Step 4: Implement UI/UX Components**

- `ScanLauncherDialog`: 3-mode target tabs (**Local Repository**, **Public GitHub Repo** with live **Org/User Repo Picker**, **1-Click Demo Repo**), optional `max_commits` & `github_token` (password input, session-only warning), validation & error alert.
- `ScanHistoryRail`: Collapsible left rail listing past scans with target type icon, commit count, and Active/Zombie badges + Delete action.
- `KpiStrip`: 4 cards (**Active in HEAD**, **Zombie Secrets**, **High Confidence**, **Commits Audited**) using `@animate-ui/react` `CountingNumber` (with `150–250ms` timing and instant fallback under reduced motion).
- `CommitTimelineChart` & `ProviderBreakdown`: Accessible custom SVG commit chronology (introduced vs. deleted secrets) + provider blast-radius horizontal bars with tooltips.
- `FindingsTable`: Dense scannable table with search input, quick filter pills (`All`, `Active`, `Zombie`, `Working Tree`, `High Confidence`, `Suppressed`), keyboard arrow/Enter selection, and skeleton loading rows.
- `FindingDrawer`: Slide-over inspector (`150–250ms` transition) with `@animate-ui/react` `Tabs` (`Context` tab showing redacted `+/-` diff, commit SHAs, branch, introduction/deletion lifecycle, entropy, confidence reason; `Remediation` tab with provider key-rotation steps, `@animate-ui/react` `CopyButton` for `git filter-repo` commands, and Triage buttons: `Mark Resolved`, `False Positive + Suppress`).
- `HookGeneratorDialog`: Preview & 1-click download/copy for standalone `pre-commit` script or `.pre-commit-config.yaml`.
- `EmptyState`: Teaches the workflow on first visit with a direct **Run Demo Repo Audit** CTA and **Scan Local/GitHub Repo** CTA.

- [ ] **Step 5: Build frontend & create `leakwatch/start.sh` and `leakwatch/README.md`**

`start.sh` creates/reuses `leakwatch/.venv`, installs `requirements.txt`, builds `frontend/dist` if missing (or `--rebuild`), and runs `uvicorn backend.main:app --host 127.0.0.1 --port ${LEAKWATCH_PORT:-8001}`.

- [ ] **Step 6: Verify end-to-end (backend tests + frontend typecheck/build + live server smoke check)**

Run:
- `cd leakwatch && pytest -v` (all backend tests pass)
- `cd leakwatch/frontend && npm run build` (`tsc -b && vite build` passes with zero errors)
- Start `leakwatch` server transiently, run Demo Repo scan via API / UI verification in browser, verify findings render, inspector drawer & export work, then stop transient server.

---

## Self-Review Checklist (Verified Against Spec)

- **Spec Coverage:** Every requirement in `2026-11-30-leakwatch-design.md` maps to Tasks 1–7 (`local`, `github_repo` + Org/User Repo Picker, `demo`, 25+ rules, Shannon entropy, AST/context suppression, `HEAD`-first + Zombie correlation, masked persistence, RFC 7807 errors, REST + WebSocket API, OLED dark UI with `@animate-ui/react`, JSON/HTML export, standalone pre-commit hook, `start.sh`, `README.md`).
- **Consistency Check:** Endpoints (`/api/v1/github/repos`, `/api/v1/scans`, `/api/v1/findings/{id}`, `/api/v1/hooks/pre-commit`, `/ws/scans/{id}`), port `8001`, status literals (`ACTIVE`, `ZOMBIE`, `WORKING_TREE`), triage states (`OPEN`, `FALSE_POSITIVE`, `RESOLVED`), and confidence values (`HIGH`, `MEDIUM`, `LOW`) match across all tasks and the design spec.
- **Review Focus Coverage:** All 5 edge-case failure modes have explicit unit/integration tests in Tasks 2, 3, 4, 5, and 6.
