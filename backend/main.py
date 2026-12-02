"""FastAPI REST API and WebSocket live telemetry server for LeakWatch."""

from __future__ import annotations

import asyncio
import logging
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.config import Settings, get_settings
from backend.db import VALID_TRIAGE_STATES, Database
from backend.engine.git_scanner import ScanProgressEvent, ScanResult, scan_repository
from backend.engine.github_client import (
    GitHubApiError,
    cleanup_clone_dir,
    clone_public_repo,
    fetch_repo_info,
    get_scan_cache_dir,
    list_owner_repos,
    parse_github_repo,
    redact_secret,
)
from backend.engine.rules import get_rules_catalog
from backend.models import (
    CreateScanRequest,
    FindingResponse,
    FindingsListResponse,
    GitHubRepoItem,
    GitHubReposResponse,
    HealthResponse,
    ProblemDetail,
    RuleCatalogItem,
    RulesListResponse,
    ScanCancelResponse,
    ScanDeleteResponse,
    ScanResponse,
    ScansListResponse,
    UpdateTriageRequest,
)
from backend.reports import (
    render_csv_report,
    render_html_report,
    render_json_report,
    render_precommit_script,
    render_precommit_yaml,
    render_sarif_report,
)
from scripts.seed_demo_repo import seed_demo_repo

logger = logging.getLogger("leakwatch.api")

_TERMINAL_SCAN_STATUSES: frozenset[str] = frozenset({"COMPLETED", "CANCELLED", "FAILED"})
_VALID_FINDING_STATUSES: frozenset[str] = frozenset({"ACTIVE", "ZOMBIE", "WORKING_TREE"})
_VALID_CONFIDENCES: frozenset[str] = frozenset({"HIGH", "MEDIUM", "LOW"})
_VALID_SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})


class ProblemError(Exception):
    """Application error serialized as an RFC 7807 Problem Details response."""

    def __init__(
        self,
        status_code: int,
        title: str,
        detail: str,
        *,
        problem_type: str = "about:blank",
    ) -> None:
        self.status_code = status_code
        self.title = title
        self.detail = detail
        self.problem_type = problem_type
        super().__init__(detail or title)


def _problem_response(
    request: Request,
    *,
    status_code: int,
    title: str,
    detail: str,
    problem_type: str = "about:blank",
) -> JSONResponse:
    """Build an RFC 7807 application/problem+json response."""
    payload = ProblemDetail(
        type=problem_type,
        title=title,
        status=status_code,
        detail=detail,
        instance=str(request.url.path),
    )
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(),
        media_type="application/problem+json",
    )


def _scrub_secret(text: str, secret: str | None) -> str:
    """Remove any in-memory token, URL credential, or basic-auth string from error messages."""
    return redact_secret(text, secret)


async def _detect_git_version() -> str | None:
    """Return the installed git binary version string, or None if unavailable."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "git",
            "--version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        if proc.returncode == 0:
            version_text = stdout.decode("utf-8", errors="replace").strip()
            return version_text or None
    except (FileNotFoundError, OSError, asyncio.TimeoutError):
        return None
    return None


@dataclass
class _ScanRuntime:
    """In-memory state for an active scan task and its WebSocket subscribers."""

    scan_id: str
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[None] | None = None
    subscribers: set[asyncio.Queue[dict[str, Any]]] = field(default_factory=set)
    latest_telemetry: dict[str, Any] | None = None


class _ScanManager:
    """Registry coordinating active background scans, cancellation, and live WS broadcasts."""

    def __init__(self) -> None:
        self._runtimes: dict[str, _ScanRuntime] = {}

    def register(self, scan_id: str) -> _ScanRuntime:
        runtime = _ScanRuntime(scan_id=scan_id)
        self._runtimes[scan_id] = runtime
        return runtime

    def get(self, scan_id: str) -> _ScanRuntime | None:
        return self._runtimes.get(scan_id)

    def active_count(self) -> int:
        return sum(
            1
            for rt in self._runtimes.values()
            if rt.task is not None and not rt.task.done()
        )

    def subscribe(self, scan_id: str) -> asyncio.Queue[dict[str, Any]] | None:
        runtime = self._runtimes.get(scan_id)
        if runtime is None:
            return None
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        runtime.subscribers.add(queue)
        return queue

    def unsubscribe(self, scan_id: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        runtime = self._runtimes.get(scan_id)
        if runtime is not None:
            runtime.subscribers.discard(queue)

    def broadcast(self, scan_id: str, event: dict[str, Any]) -> None:
        runtime = self._runtimes.get(scan_id)
        if runtime is None:
            return
        runtime.latest_telemetry = event
        for queue in list(runtime.subscribers):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    def remove(self, scan_id: str) -> None:
        self._runtimes.pop(scan_id, None)

    async def shutdown_all(self) -> None:
        """Cancel and await all running background scan tasks during app shutdown."""
        active_tasks: list[asyncio.Task[None]] = []
        for runtime in list(self._runtimes.values()):
            runtime.cancel_event.set()
            if runtime.task is not None and not runtime.task.done():
                active_tasks.append(runtime.task)
        if active_tasks:
            for task in active_tasks:
                task.cancel()
            await asyncio.gather(*active_tasks, return_exceptions=True)
        self._runtimes.clear()


def _build_snapshot_payload(
    scan: dict[str, Any],
    *,
    event_type: str = "snapshot",
    telemetry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a consistent WebSocket telemetry payload from a DB scan row and optional live progress."""
    status = scan["status"]
    stage = telemetry.get("stage") if telemetry else status.lower()
    message = (
        telemetry.get("message")
        if telemetry
        else (scan.get("error_message") or f"Scan status: {status}")
    )
    return {
        "type": event_type,
        "scan_id": scan["id"],
        "status": status,
        "stage": stage,
        "message": message,
        "commits_scanned": (
            telemetry.get("commits_scanned", scan["commits_scanned"])
            if telemetry and status not in _TERMINAL_SCAN_STATUSES
            else scan["commits_scanned"]
        ),
        "total_commits": (
            telemetry.get("total_commits", scan["total_commits"])
            if telemetry and status not in _TERMINAL_SCAN_STATUSES
            else scan["total_commits"]
        ),
        "files_scanned": (
            telemetry.get("files_scanned", scan["files_scanned"])
            if telemetry and status not in _TERMINAL_SCAN_STATUSES
            else scan["files_scanned"]
        ),
        "findings_count": (
            telemetry.get("findings_count", scan["findings_count"])
            if telemetry and status not in _TERMINAL_SCAN_STATUSES
            else scan["findings_count"]
        ),
        "active_count": scan["active_count"],
        "zombie_count": scan["zombie_count"],
        "working_tree_count": scan["working_tree_count"],
        "high_confidence_count": scan["high_confidence_count"],
        "scan": scan,
    }


async def _run_scan_job(
    *,
    scan_id: str,
    target_type: str,
    target_value: str,
    repository_label: str,
    resolved_local_path: Path | None,
    github_owner: str | None,
    github_repo: str | None,
    github_token: str | None,
    max_commits: int,
    include_low_confidence: bool,
    scan_working_tree: bool,
    settings: Settings,
    db: Database,
    manager: _ScanManager,
    runtime: _ScanRuntime,
) -> None:
    """Execute a repository scan in the background, persist results, and broadcast telemetry."""
    clone_cache_dir: Path | None = None
    try:
        running_scan = await asyncio.to_thread(
            db.update_scan_completion,
            scan_id,
            status="RUNNING",
        )
        if running_scan is None:
            return

        manager.broadcast(
            scan_id,
            _build_snapshot_payload(
                running_scan,
                event_type="progress",
                telemetry={
                    "stage": "initializing",
                    "message": f"Starting audit for {repository_label}",
                    "commits_scanned": 0,
                    "total_commits": 0,
                    "files_scanned": 0,
                    "findings_count": 0,
                },
            ),
        )

        async def _on_progress(event: ScanProgressEvent) -> None:
            payload: dict[str, Any] = {
                "type": "finding" if event.finding_preview else "progress",
                "scan_id": scan_id,
                "status": "RUNNING",
                "stage": event.stage,
                "message": event.message,
                "commits_scanned": event.commits_scanned,
                "total_commits": event.total_commits,
                "files_scanned": event.files_scanned,
                "findings_count": event.findings_count,
                "finding_preview": event.finding_preview,
            }
            manager.broadcast(scan_id, payload)

        scan_path: Path
        effective_working_tree = scan_working_tree

        if target_type == "demo":
            if runtime.cancel_event.is_set():
                raise asyncio.CancelledError
            scan_path = await asyncio.to_thread(seed_demo_repo, settings.demo_repo_dir)
        elif target_type == "local":
            assert resolved_local_path is not None
            scan_path = resolved_local_path
        elif target_type == "github_repo":
            assert github_owner is not None and github_repo is not None
            clone_cache_dir = get_scan_cache_dir(settings, scan_id)
            manager.broadcast(
                scan_id,
                {
                    "type": "progress",
                    "scan_id": scan_id,
                    "status": "RUNNING",
                    "stage": "cloning",
                    "message": f"Fetching metadata and cloning {github_owner}/{github_repo}",
                    "commits_scanned": 0,
                    "total_commits": 0,
                    "files_scanned": 0,
                    "findings_count": 0,
                },
            )
            repo_info = await fetch_repo_info(github_owner, github_repo, token=github_token)
            if runtime.cancel_event.is_set():
                raise asyncio.CancelledError
            scan_path = await clone_public_repo(
                repo_info.clone_url,
                clone_cache_dir,
                max_commits=max_commits,
                token=github_token,
                cancel_event=runtime.cancel_event,
            )
            effective_working_tree = False
        else:
            raise ValueError(f"Unsupported target_type: {target_type}")

        scan_result: ScanResult = await scan_repository(
            scan_path,
            max_commits=max_commits,
            include_low_confidence=include_low_confidence,
            scan_working_tree=effective_working_tree,
            repository_label=repository_label,
            cancel_event=runtime.cancel_event,
            on_progress=_on_progress,
        )

        if runtime.cancel_event.is_set() or scan_result.cancelled:
            cancelled_scan = await asyncio.to_thread(
                db.update_scan_completion,
                scan_id,
                scan_result=scan_result,
                status="CANCELLED",
                error_message="Scan cancelled by user",
            )
            if cancelled_scan is not None:
                manager.broadcast(
                    scan_id,
                    _build_snapshot_payload(cancelled_scan, event_type="cancelled"),
                )
            return

        # Persist findings BEFORE marking scan COMPLETED so polling callers never see empty findings.
        if scan_result.findings:
            await asyncio.to_thread(db.insert_findings, scan_id, scan_result.findings)

        completed_scan = await asyncio.to_thread(
            db.update_scan_completion,
            scan_id,
            scan_result=scan_result,
            status="COMPLETED",
        )
        if completed_scan is not None:
            manager.broadcast(
                scan_id,
                _build_snapshot_payload(completed_scan, event_type="completed"),
            )

    except asyncio.CancelledError:
        cancelled_scan = await asyncio.to_thread(
            db.update_scan_completion,
            scan_id,
            status="CANCELLED",
            error_message="Scan cancelled by user",
        )
        if cancelled_scan is not None:
            manager.broadcast(
                scan_id,
                _build_snapshot_payload(cancelled_scan, event_type="cancelled"),
            )
    except GitHubApiError as exc:
        safe_detail = _scrub_secret(f"{exc.title}: {exc.detail}", github_token)
        failed_scan = await asyncio.to_thread(
            db.update_scan_completion,
            scan_id,
            status="FAILED",
            error_message=safe_detail,
        )
        if failed_scan is not None:
            manager.broadcast(
                scan_id,
                _build_snapshot_payload(failed_scan, event_type="failed"),
            )
    except Exception as exc:
        safe_detail = _scrub_secret(str(exc), github_token) or "Unexpected scan error."
        logger.error("Scan %s failed unexpectedly: %s", scan_id, safe_detail)
        failed_scan = await asyncio.to_thread(
            db.update_scan_completion,
            scan_id,
            status="FAILED",
            error_message=safe_detail,
        )
        if failed_scan is not None:
            manager.broadcast(
                scan_id,
                _build_snapshot_payload(failed_scan, event_type="failed"),
            )
    finally:
        github_token = None
        if clone_cache_dir is not None:
            await asyncio.to_thread(cleanup_clone_dir, clone_cache_dir)
        manager.remove(scan_id)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure a LeakWatch FastAPI application instance."""
    resolved_settings = settings or get_settings()
    db = Database(resolved_settings.db_path)
    db.init_schema()
    scan_manager = _ScanManager()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        resolved_settings.cache_dir.mkdir(parents=True, exist_ok=True)
        app_instance.state.git_version = await _detect_git_version()
        try:
            yield
        finally:
            await scan_manager.shutdown_all()

    app = FastAPI(
        title="LeakWatch API",
        version="1.0.0",
        description="Git Secret Lifecycle & Zombie Exposure Auditor API",
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.db = db
    app.state.scan_manager = scan_manager
    app.state.git_version = None

    @app.exception_handler(ProblemError)
    async def _handle_problem_error(request: Request, exc: ProblemError) -> JSONResponse:
        return _problem_response(
            request,
            status_code=exc.status_code,
            title=exc.title,
            detail=exc.detail,
            problem_type=exc.problem_type,
        )

    @app.exception_handler(GitHubApiError)
    async def _handle_github_error(request: Request, exc: GitHubApiError) -> JSONResponse:
        return _problem_response(
            request,
            status_code=exc.status_code,
            title=exc.title,
            detail=exc.detail,
            problem_type="https://leakwatch.local/problems/github-api",
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = exc.errors()
        detail_parts = [
            f"{'.'.join(str(loc) for loc in err.get('loc', ()))}: {err.get('msg', 'Invalid value')}"
            for err in errors
        ]
        return _problem_response(
            request,
            status_code=422,
            title="Request validation failed",
            detail="; ".join(detail_parts) or "Invalid request payload.",
            problem_type="https://leakwatch.local/problems/validation-error",
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        return _problem_response(
            request,
            status_code=exc.status_code,
            title=str(exc.detail) if exc.status_code < 500 else "HTTP Error",
            detail=str(exc.detail or f"HTTP {exc.status_code}"),
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s", request.url.path)
        return _problem_response(
            request,
            status_code=500,
            title="Internal Server Error",
            detail="An unexpected internal error occurred.",
        )

    @app.get("/api/v1/health", response_model=HealthResponse)
    async def get_health() -> HealthResponse:
        git_ver = app.state.git_version
        if git_ver is None:
            git_ver = await _detect_git_version()
            app.state.git_version = git_ver
        return HealthResponse(
            status="ok",
            service="LeakWatch",
            version="1.0.0",
            git_version=git_ver,
            active_scans=scan_manager.active_count(),
        )

    @app.get("/api/v1/rules", response_model=RulesListResponse)
    async def list_rules() -> RulesListResponse:
        catalog = [RuleCatalogItem(**item) for item in get_rules_catalog()]
        return RulesListResponse(rules=catalog, total=len(catalog))

    @app.get("/api/v1/github/repos", response_model=GitHubReposResponse)
    async def get_github_repos(
        owner: str = Query(..., min_length=1, max_length=100),
        x_github_token: str | None = Header(default=None, alias="X-GitHub-Token"),
    ) -> GitHubReposResponse:
        try:
            repos = await list_owner_repos(owner, token=x_github_token)
        except ValueError as exc:
            raise ProblemError(
                status_code=400,
                title="Invalid GitHub owner",
                detail=str(exc),
                problem_type="https://leakwatch.local/problems/invalid-github-owner",
            ) from exc

        items = [
            GitHubRepoItem(
                full_name=r.full_name,
                description=r.description,
                html_url=r.html_url,
                clone_url=r.clone_url,
                default_branch=r.default_branch,
                stars=r.stars,
                updated_at=r.updated_at,
                is_fork=r.is_fork,
                archived=r.archived,
            )
            for r in repos
        ]
        return GitHubReposResponse(owner=owner.strip(), repos=items, total=len(items))

    @app.post("/api/v1/scans", response_model=ScanResponse, status_code=202)
    async def start_scan(payload: CreateScanRequest) -> ScanResponse:
        target_raw = payload.target.strip()
        resolved_local_path: Path | None = None
        github_owner: str | None = None
        github_repo: str | None = None
        source_target = target_raw
        repository_label = ""
        repo_type = "git"

        if payload.target_type == "local":
            if not target_raw:
                raise ProblemError(
                    status_code=400,
                    title="Invalid local target path",
                    detail="Target directory path must not be empty for local scans.",
                    problem_type="https://leakwatch.local/problems/invalid-local-target",
                )
            try:
                candidate = Path(target_raw).expanduser().resolve()
            except OSError as exc:
                raise ProblemError(
                    status_code=400,
                    title="Invalid local target path",
                    detail=f"Unable to resolve path '{target_raw}': {exc}",
                    problem_type="https://leakwatch.local/problems/invalid-local-target",
                ) from exc

            if not candidate.exists():
                raise ProblemError(
                    status_code=400,
                    title="Local target path does not exist",
                    detail=f"Directory '{candidate}' does not exist.",
                    problem_type="https://leakwatch.local/problems/invalid-local-target",
                )
            if not candidate.is_dir():
                raise ProblemError(
                    status_code=400,
                    title="Local target is not a directory",
                    detail=f"Path '{candidate}' must be a directory.",
                    problem_type="https://leakwatch.local/problems/invalid-local-target",
                )
            resolved_local_path = candidate
            source_target = str(candidate)
            repository_label = candidate.name or str(candidate)
            repo_type = "git" if (candidate / ".git").exists() else "directory"

        elif payload.target_type == "github_repo":
            try:
                github_owner, github_repo = parse_github_repo(target_raw)
            except ValueError as exc:
                raise ProblemError(
                    status_code=400,
                    title="Invalid GitHub repository reference",
                    detail=str(exc),
                    problem_type="https://leakwatch.local/problems/invalid-github-repo",
                ) from exc
            source_target = f"{github_owner}/{github_repo}"
            repository_label = source_target
            repo_type = "git"

        elif payload.target_type == "demo":
            source_target = "demo"
            repository_label = "leakwatch-demo"
            repo_type = "git"

        scan_id = uuid.uuid4().hex
        created_scan = await asyncio.to_thread(
            db.create_scan,
            scan_id=scan_id,
            source_type=payload.target_type,
            source_target=source_target,
            repository_label=repository_label,
            repo_type=repo_type,
            is_bare=(payload.target_type == "github_repo"),
            status="PENDING",
        )

        runtime = scan_manager.register(scan_id)
        runtime.task = asyncio.create_task(
            _run_scan_job(
                scan_id=scan_id,
                target_type=payload.target_type,
                target_value=source_target,
                repository_label=repository_label,
                resolved_local_path=resolved_local_path,
                github_owner=github_owner,
                github_repo=github_repo,
                github_token=payload.github_token,
                max_commits=payload.max_commits,
                include_low_confidence=payload.include_low_confidence,
                scan_working_tree=payload.scan_working_tree,
                settings=resolved_settings,
                db=db,
                manager=scan_manager,
                runtime=runtime,
            )
        )

        return ScanResponse(**created_scan, scan_id=scan_id)

    @app.get("/api/v1/scans", response_model=ScansListResponse)
    async def list_scans(
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
    ) -> ScansListResponse:
        rows = await asyncio.to_thread(db.list_scans, limit, offset)
        scans = [ScanResponse(**row, scan_id=row["id"]) for row in rows]
        return ScansListResponse(scans=scans, total=len(scans), limit=limit, offset=offset)

    @app.get("/api/v1/scans/{scan_id}", response_model=ScanResponse)
    async def get_scan(scan_id: str) -> ScanResponse:
        row = await asyncio.to_thread(db.get_scan, scan_id)
        if row is None:
            raise ProblemError(
                status_code=404,
                title="Scan not found",
                detail=f"Scan '{scan_id}' does not exist.",
                problem_type="https://leakwatch.local/problems/scan-not-found",
            )
        return ScanResponse(**row, scan_id=row["id"])

    @app.post("/api/v1/scans/{scan_id}/cancel", response_model=ScanCancelResponse)
    async def cancel_scan(scan_id: str) -> ScanCancelResponse:
        scan = await asyncio.to_thread(db.get_scan, scan_id)
        if scan is None:
            raise ProblemError(
                status_code=404,
                title="Scan not found",
                detail=f"Scan '{scan_id}' does not exist.",
                problem_type="https://leakwatch.local/problems/scan-not-found",
            )

        if scan["status"] in _TERMINAL_SCAN_STATUSES:
            return ScanCancelResponse(
                scan_id=scan_id,
                id=scan_id,
                status=scan["status"],
                cancelled=scan["status"] == "CANCELLED",
                message=f"Scan is already in terminal state '{scan['status']}'.",
            )

        runtime = scan_manager.get(scan_id)
        if runtime is not None:
            runtime.cancel_event.set()
            if runtime.task is not None and not runtime.task.done():
                try:
                    await asyncio.wait_for(asyncio.shield(runtime.task), timeout=1.5)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    pass
                except Exception:
                    pass

        refreshed = await asyncio.to_thread(db.get_scan, scan_id)
        if refreshed is not None and refreshed["status"] not in _TERMINAL_SCAN_STATUSES:
            refreshed = await asyncio.to_thread(
                db.update_scan_completion,
                scan_id,
                status="CANCELLED",
                error_message="Scan cancelled by user",
            )
            if refreshed is not None:
                scan_manager.broadcast(
                    scan_id,
                    _build_snapshot_payload(refreshed, event_type="cancelled"),
                )

        final_status = refreshed["status"] if refreshed is not None else "CANCELLED"
        return ScanCancelResponse(
            scan_id=scan_id,
            id=scan_id,
            status=final_status,
            cancelled=final_status == "CANCELLED",
            message="Scan cancellation requested.",
        )

    @app.delete("/api/v1/scans/{scan_id}", response_model=ScanDeleteResponse)
    async def delete_scan(scan_id: str) -> ScanDeleteResponse:
        runtime = scan_manager.get(scan_id)
        if runtime is not None:
            runtime.cancel_event.set()
            if runtime.task is not None and not runtime.task.done():
                runtime.task.cancel()
                try:
                    await asyncio.wait_for(runtime.task, timeout=2.0)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    pass
                except Exception:
                    pass

        deleted = await asyncio.to_thread(db.delete_scan, scan_id)
        if not deleted:
            raise ProblemError(
                status_code=404,
                title="Scan not found",
                detail=f"Scan '{scan_id}' does not exist.",
                problem_type="https://leakwatch.local/problems/scan-not-found",
            )
        return ScanDeleteResponse(scan_id=scan_id, deleted=True)

    @app.get("/api/v1/scans/{scan_id}/findings", response_model=FindingsListResponse)
    async def list_scan_findings(
        scan_id: str,
        status: str | None = Query(default=None),
        confidence: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        provider: str | None = Query(default=None),
        triage_state: str | None = Query(default=None),
        q: str | None = Query(default=None),
        limit: int = Query(200, ge=1, le=1000),
        offset: int = Query(0, ge=0),
    ) -> FindingsListResponse:
        scan = await asyncio.to_thread(db.get_scan, scan_id)
        if scan is None:
            raise ProblemError(
                status_code=404,
                title="Scan not found",
                detail=f"Scan '{scan_id}' does not exist.",
                problem_type="https://leakwatch.local/problems/scan-not-found",
            )

        norm_status = status.strip().upper() if status else None
        norm_confidence = confidence.strip().upper() if confidence else None
        norm_severity = severity.strip().upper() if severity else None
        norm_triage = triage_state.strip().upper() if triage_state else None

        if norm_status and norm_status not in _VALID_FINDING_STATUSES:
            raise ProblemError(
                status_code=400,
                title="Invalid finding status filter",
                detail=f"Unsupported status '{status}'. Expected ACTIVE, ZOMBIE, or WORKING_TREE.",
            )
        if norm_confidence and norm_confidence not in _VALID_CONFIDENCES:
            raise ProblemError(
                status_code=400,
                title="Invalid confidence filter",
                detail=f"Unsupported confidence '{confidence}'. Expected HIGH, MEDIUM, or LOW.",
            )
        if norm_severity and norm_severity not in _VALID_SEVERITIES:
            raise ProblemError(
                status_code=400,
                title="Invalid severity filter",
                detail=f"Unsupported severity '{severity}'. Expected CRITICAL, HIGH, MEDIUM, or LOW.",
            )
        if norm_triage and norm_triage not in VALID_TRIAGE_STATES:
            raise ProblemError(
                status_code=400,
                title="Invalid triage state filter",
                detail=f"Unsupported triage_state '{triage_state}'.",
            )

        rows = await asyncio.to_thread(
            db.list_findings,
            scan_id,
            status=norm_status,
            confidence=norm_confidence,
            severity=norm_severity,
            provider=provider.strip() if provider else None,
            triage_state=norm_triage,
            q=q,
            limit=limit,
            offset=offset,
        )
        items = [FindingResponse(**row) for row in rows]
        return FindingsListResponse(
            scan_id=scan_id,
            findings=items,
            total=len(items),
            limit=limit,
            offset=offset,
        )

    @app.patch("/api/v1/findings/{finding_id}", response_model=FindingResponse)
    async def update_finding_triage(
        finding_id: int,
        payload: UpdateTriageRequest,
    ) -> FindingResponse:
        updated = await asyncio.to_thread(
            db.update_finding_triage,
            finding_id,
            payload.triage_state,
            persist_suppression=payload.persist_suppression,
            reason=payload.reason,
        )
        if updated is None:
            raise ProblemError(
                status_code=404,
                title="Finding not found",
                detail=f"Finding '{finding_id}' does not exist.",
                problem_type="https://leakwatch.local/problems/finding-not-found",
            )
        return FindingResponse(**updated)

    @app.get("/api/v1/scans/{scan_id}/export")
    async def export_scan_report(
        scan_id: str,
        format: str = Query("json"),
    ) -> Response:
        fmt = format.strip().lower()
        if fmt not in {"json", "html", "csv", "sarif"}:
            raise ProblemError(
                status_code=400,
                title="Invalid export format",
                detail=f"Unsupported export format '{format}'. Expected 'json', 'html', 'csv', or 'sarif'.",
            )

        scan = await asyncio.to_thread(db.get_scan, scan_id)
        if scan is None:
            raise ProblemError(
                status_code=404,
                title="Scan not found",
                detail=f"Scan '{scan_id}' does not exist.",
                problem_type="https://leakwatch.local/problems/scan-not-found",
            )

        findings = await asyncio.to_thread(db.list_findings, scan_id, limit=10_000, offset=0)
        if fmt == "json":
            content = render_json_report(scan, findings)
            media_type = "application/json; charset=utf-8"
        elif fmt == "html":
            content = render_html_report(scan, findings)
            media_type = "text/html; charset=utf-8"
        elif fmt == "csv":
            content = render_csv_report(scan, findings)
            media_type = "text/csv; charset=utf-8"
        else:
            content = render_sarif_report(scan, findings)
            media_type = "application/sarif+json; charset=utf-8"

        return Response(
            content=content,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="leakwatch-{scan_id}.{fmt}"',
            },
        )

    @app.get("/api/v1/hooks/pre-commit")
    async def download_precommit_hook(format: str = Query("sh")) -> Response:
        fmt = format.strip().lower()
        if fmt == "sh":
            content = render_precommit_script()
            media_type = "text/x-python; charset=utf-8"
            filename = "leakwatch-pre-commit.py"
        elif fmt == "yaml":
            content = render_precommit_yaml()
            media_type = "application/x-yaml; charset=utf-8"
            filename = ".pre-commit-config.yaml"
        else:
            raise ProblemError(
                status_code=400,
                title="Invalid pre-commit hook format",
                detail=f"Unsupported hook format '{format}'. Expected 'sh' or 'yaml'.",
            )

        return Response(
            content=content,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
            },
        )

    @app.websocket("/ws/scans/{scan_id}")
    async def websocket_scan_telemetry(websocket: WebSocket, scan_id: str) -> None:
        await websocket.accept()
        queue = scan_manager.subscribe(scan_id)
        try:
            scan = await asyncio.to_thread(db.get_scan, scan_id)
            if scan is None:
                await websocket.send_json(
                    {
                        "type": "error",
                        "status": 404,
                        "title": "Scan not found",
                        "detail": f"Scan '{scan_id}' does not exist.",
                    }
                )
                await websocket.close(code=4404)
                return

            runtime = scan_manager.get(scan_id)
            latest = runtime.latest_telemetry if runtime is not None else None
            await websocket.send_json(
                _build_snapshot_payload(scan, event_type="snapshot", telemetry=latest)
            )

            if scan["status"] in _TERMINAL_SCAN_STATUSES:
                await websocket.close(code=1000)
                return

            if queue is None:
                # Race window: scan transitioned out of active registry just before subscribe
                refreshed = await asyncio.to_thread(db.get_scan, scan_id)
                if refreshed is not None:
                    await websocket.send_json(
                        _build_snapshot_payload(
                            refreshed,
                            event_type=refreshed["status"].lower(),
                        )
                    )
                await websocket.close(code=1000)
                return

            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    refreshed = await asyncio.to_thread(db.get_scan, scan_id)
                    if refreshed is None:
                        await websocket.send_json(
                            {
                                "type": "error",
                                "status": 404,
                                "title": "Scan not found",
                                "detail": f"Scan '{scan_id}' does not exist.",
                            }
                        )
                        await websocket.close(code=4404)
                        return
                    if refreshed["status"] in _TERMINAL_SCAN_STATUSES:
                        await websocket.send_json(
                            _build_snapshot_payload(
                                refreshed,
                                event_type=refreshed["status"].lower(),
                            )
                        )
                        await websocket.close(code=1000)
                        return
                    continue

                await websocket.send_json(event)
                if event.get("status") in _TERMINAL_SCAN_STATUSES:
                    await websocket.close(code=1000)
                    return
        except WebSocketDisconnect:
            return
        finally:
            if queue is not None:
                scan_manager.unsubscribe(scan_id, queue)

    # Mount built frontend SPA only when dist/index.html exists, never intercepting /api/* or /ws/*
    dist_dir = resolved_settings.frontend_dist_dir.resolve()
    index_file = dist_dir / "index.html"
    if index_file.is_file():
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir():
            app.mount(
                "/assets",
                StaticFiles(directory=str(assets_dir)),
                name="frontend-assets",
            )

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> FileResponse:
            clean_path = full_path.lstrip("/")
            if (
                clean_path == "api"
                or clean_path.startswith("api/")
                or clean_path == "ws"
                or clean_path.startswith("ws/")
            ):
                raise ProblemError(
                    status_code=404,
                    title="Not Found",
                    detail=f"Endpoint '/{clean_path}' was not found.",
                )

            if clean_path:
                candidate = (dist_dir / clean_path).resolve()
                if candidate.is_relative_to(dist_dir) and candidate.is_file():
                    return FileResponse(candidate)

            return FileResponse(index_file)

    return app


app = create_app()
