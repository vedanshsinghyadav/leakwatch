"""Integration tests for LeakWatch FastAPI REST endpoints and WebSocket telemetry."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.config import Settings
from backend.engine.git_scanner import ScanProgressEvent, ScanResult, scan_repository
from backend.engine.github_client import GitHubApiError, GitHubRepoInfo
from backend.main import _scrub_secret, create_app


def _make_settings(tmp_path: Path, *, with_frontend: bool = False) -> Settings:
    """Create isolated temporary Settings for hermetic API tests."""
    frontend_dist = tmp_path / "frontend_dist"
    if with_frontend:
        frontend_dist.mkdir(parents=True, exist_ok=True)
        (frontend_dist / "index.html").write_text(
            "<!doctype html><html><body>LeakWatch SPA</body></html>",
            encoding="utf-8",
        )
        assets_dir = frontend_dist / "assets"
        assets_dir.mkdir(exist_ok=True)
        (assets_dir / "app.js").write_text("console.log('leakwatch');", encoding="utf-8")

    return Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "data" / "leakwatch.db",
        cache_dir=tmp_path / ".cache",
        demo_repo_dir=tmp_path / ".demo-repo",
        frontend_dist_dir=frontend_dist,
        port=8001,
    )


def _assert_problem_detail(response: Any, expected_status: int) -> dict[str, Any]:
    """Assert that a response conforms to RFC 7807 Problem Details."""
    assert response.status_code == expected_status
    assert response.headers.get("content-type", "").startswith("application/problem+json")
    body = response.json()
    for field in ("type", "title", "status", "detail", "instance"):
        assert field in body
    assert body["status"] == expected_status
    assert isinstance(body["title"], str) and body["title"]
    assert isinstance(body["detail"], str) and body["detail"]
    return body


def _wait_for_scan_terminal(
    client: TestClient,
    scan_id: str,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Poll GET /api/v1/scans/{scan_id} until the scan reaches a terminal state."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        resp = client.get(f"/api/v1/scans/{scan_id}")
        assert resp.status_code == 200
        payload = resp.json()
        if payload["status"] in {"COMPLETED", "CANCELLED", "FAILED"}:
            return payload
        time.sleep(0.05)
    raise AssertionError(f"Scan {scan_id} did not finish within {timeout_seconds}s")


def test_health_and_rules_catalog(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        health_resp = client.get("/api/v1/health")
        assert health_resp.status_code == 200
        health = health_resp.json()
        assert health["status"] == "ok"
        assert health["service"] == "LeakWatch"
        assert "git_version" in health and health["git_version"]
        assert "git version" in health["git_version"].lower()
        assert health["active_scans"] == 0

        rules_resp = client.get("/api/v1/rules")
        assert rules_resp.status_code == 200
        rules_data = rules_resp.json()
        assert rules_data["total"] >= 25
        assert len(rules_data["rules"]) >= 25
        first_rule = rules_data["rules"][0]
        for key in (
            "rule_id",
            "name",
            "category",
            "provider",
            "severity",
            "blast_radius",
            "remediation_steps",
        ):
            assert key in first_rule


def test_demo_scan_lifecycle_findings_filter_and_triage(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        start_resp = client.post(
            "/api/v1/scans",
            json={"target_type": "demo", "target": "demo"},
        )
        assert start_resp.status_code == 202
        accepted = start_resp.json()
        scan_id = accepted["scan_id"]
        assert scan_id
        assert accepted["id"] == scan_id

        completed = _wait_for_scan_terminal(client, scan_id)
        assert completed["status"] == "COMPLETED"
        assert completed["commits_scanned"] >= 6
        assert completed["active_count"] >= 1
        assert completed["zombie_count"] >= 1

        list_resp = client.get("/api/v1/scans")
        assert list_resp.status_code == 200
        scans_list = list_resp.json()["scans"]
        assert any(s["id"] == scan_id for s in scans_list)

        findings_resp = client.get(f"/api/v1/scans/{scan_id}/findings")
        assert findings_resp.status_code == 200
        findings = findings_resp.json()["findings"]
        statuses = {item["status"] for item in findings}
        assert "ACTIVE" in statuses
        assert "ZOMBIE" in statuses

        active_only = client.get(f"/api/v1/scans/{scan_id}/findings?status=ACTIVE").json()["findings"]
        assert active_only and all(f["status"] == "ACTIVE" for f in active_only)

        zombie_only = client.get(f"/api/v1/scans/{scan_id}/findings?status=ZOMBIE").json()["findings"]
        assert zombie_only and all(f["status"] == "ZOMBIE" for f in zombie_only)

        target_finding = findings[0]
        finding_id = target_finding["id"]
        patch_resp = client.patch(
            f"/api/v1/findings/{finding_id}",
            json={
                "triage_state": "FALSE_POSITIVE",
                "persist_suppression": True,
                "reason": "Verified test credential",
            },
        )
        assert patch_resp.status_code == 200
        patched = patch_resp.json()
        assert patched["triage_state"] == "FALSE_POSITIVE"
        assert patched["triage_reason"] == "Verified test credential"

        # A second scan inherits the persisted suppression automatically
        second_resp = client.post(
            "/api/v1/scans",
            json={"target_type": "demo", "target": "demo"},
        )
        assert second_resp.status_code == 202
        second_id = second_resp.json()["scan_id"]
        _wait_for_scan_terminal(client, second_id)
        second_findings = client.get(f"/api/v1/scans/{second_id}/findings").json()["findings"]
        matching = [f for f in second_findings if f["fingerprint"] == target_finding["fingerprint"]]
        assert matching
        assert all(f["triage_state"] == "FALSE_POSITIVE" for f in matching)


def test_local_path_validation_and_rfc7807_errors(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        missing_path = tmp_path / "does-not-exist"
        resp = client.post(
            "/api/v1/scans",
            json={"target_type": "local", "target": str(missing_path)},
        )
        problem = _assert_problem_detail(resp, 400)
        assert "does not exist" in problem["detail"].lower() or "not found" in problem["detail"].lower()

        file_target = tmp_path / "regular-file.txt"
        file_target.write_text("hello", encoding="utf-8")
        file_resp = client.post(
            "/api/v1/scans",
            json={"target_type": "local", "target": str(file_target)},
        )
        _assert_problem_detail(file_resp, 400)

        missing_scan = client.get("/api/v1/scans/nonexistent-scan-id")
        _assert_problem_detail(missing_scan, 404)

        missing_finding = client.patch(
            "/api/v1/findings/999999",
            json={"triage_state": "RESOLVED"},
        )
        _assert_problem_detail(missing_finding, 404)

        invalid_validation = client.post(
            "/api/v1/scans",
            json={"target_type": "invalid_type", "target": "foo"},
        )
        _assert_problem_detail(invalid_validation, 422)


def test_export_reports_and_precommit_hooks(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        start_resp = client.post(
            "/api/v1/scans",
            json={"target_type": "demo", "target": "demo"},
        )
        scan_id = start_resp.json()["scan_id"]
        _wait_for_scan_terminal(client, scan_id)

        json_export = client.get(f"/api/v1/scans/{scan_id}/export?format=json")
        assert json_export.status_code == 200
        assert f'filename="leakwatch-{scan_id}.json"' in json_export.headers.get("content-disposition", "")
        report_payload = json.loads(json_export.text)
        assert report_payload["tool"] == "LeakWatch"
        assert report_payload["scan"]["id"] == scan_id
        assert len(report_payload["findings"]) >= 2

        html_export = client.get(f"/api/v1/scans/{scan_id}/export?format=html")
        assert html_export.status_code == 200
        assert f'filename="leakwatch-{scan_id}.html"' in html_export.headers.get("content-disposition", "")
        assert "<!DOCTYPE html>" in html_export.text
        assert "LeakWatch" in html_export.text

        csv_export = client.get(f"/api/v1/scans/{scan_id}/export?format=csv")
        assert csv_export.status_code == 200
        assert f'filename="leakwatch-{scan_id}.csv"' in csv_export.headers.get("content-disposition", "")
        assert "rule_id,rule_name,provider,severity" in csv_export.text

        sarif_export = client.get(f"/api/v1/scans/{scan_id}/export?format=sarif")
        assert sarif_export.status_code == 200
        assert f'filename="leakwatch-{scan_id}.sarif"' in sarif_export.headers.get("content-disposition", "")
        sarif_payload = json.loads(sarif_export.text)
        assert sarif_payload["version"] == "2.1.0"
        assert sarif_payload["runs"][0]["tool"]["driver"]["name"] == "LeakWatch"
        assert len(sarif_payload["runs"][0]["results"]) >= 2

        bad_export = client.get(f"/api/v1/scans/{scan_id}/export?format=pdf")
        _assert_problem_detail(bad_export, 400)

        sh_hook = client.get("/api/v1/hooks/pre-commit?format=sh")
        assert sh_hook.status_code == 200
        assert "attachment" in sh_hook.headers.get("content-disposition", "")
        assert "#!/usr/bin/env python3" in sh_hook.text

        yaml_hook = client.get("/api/v1/hooks/pre-commit?format=yaml")
        assert yaml_hook.status_code == 200
        assert "attachment" in yaml_hook.headers.get("content-disposition", "")
        assert "leakwatch-secret-scan" in yaml_hook.text

        bad_hook = client.get("/api/v1/hooks/pre-commit?format=bat")
        _assert_problem_detail(bad_hook, 400)


def test_github_repos_picker_and_github_scan_token_safety_and_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Prepare a local bare git repo to simulate GitHub remote cloning
    source_repo = tmp_path / "upstream_repo"
    source_repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=source_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=source_repo, check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=source_repo, check=True)
    (source_repo / "config.py").write_text(
        'AWS_KEY = "' + "AKIA" + 'SYNTH9X8W7V6U5T4"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "-A"], cwd=source_repo, check=True)
    subprocess.run(["git", "commit", "-m", "add key"], cwd=source_repo, check=True, capture_output=True)

    observed_tokens: list[str | None] = []

    async def fake_list_owner_repos(owner: str, token: str | None = None) -> list[GitHubRepoInfo]:
        observed_tokens.append(token)
        if owner == "missing-org":
            raise GitHubApiError(404, "GitHub owner not found", "No such org")
        return [
            GitHubRepoInfo(
                full_name=f"{owner}/payments",
                description="Payments service",
                html_url=f"https://github.com/{owner}/payments",
                clone_url=f"https://github.com/{owner}/payments.git",
                default_branch="main",
                stars=42,
                updated_at="2026-10-01T00:00:00Z",
                is_fork=False,
                archived=False,
            )
        ]

    async def fake_fetch_repo_info(owner: str, repo: str, token: str | None = None) -> GitHubRepoInfo:
        observed_tokens.append(token)
        return GitHubRepoInfo(
            full_name=f"{owner}/{repo}",
            description="Sample",
            html_url=f"https://github.com/{owner}/{repo}",
            clone_url=source_repo.as_uri(),
            default_branch="main",
            stars=10,
            updated_at="2026-10-01T00:00:00Z",
            is_fork=False,
            archived=False,
        )

    async def fake_clone_public_repo(
        clone_url: str,
        dest_dir: Path,
        max_commits: int = 500,
        token: str | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> Path:
        observed_tokens.append(token)
        subprocess.run(
            ["git", "clone", "--bare", str(source_repo), str(dest_dir)],
            check=True,
            capture_output=True,
        )
        return dest_dir

    monkeypatch.setattr("backend.main.list_owner_repos", fake_list_owner_repos)
    monkeypatch.setattr("backend.main.fetch_repo_info", fake_fetch_repo_info)
    monkeypatch.setattr("backend.main.clone_public_repo", fake_clone_public_repo)

    settings = _make_settings(tmp_path)
    app = create_app(settings)
    secret_pat = "ghp_" + "SuperSecretTokenNeverStoreInDb123456"

    with TestClient(app) as client:
        # Bad github target fails before 202
        bad_repo = client.post(
            "/api/v1/scans",
            json={"target_type": "github_repo", "target": "not a valid repo"},
        )
        _assert_problem_detail(bad_repo, 400)

        # Repo picker success and RFC 7807 error mapping
        repos_ok = client.get(
            "/api/v1/github/repos?owner=octocat",
            headers={"X-GitHub-Token": secret_pat},
        )
        assert repos_ok.status_code == 200
        assert repos_ok.json()["repos"][0]["full_name"] == "octocat/payments"

        repos_404 = client.get("/api/v1/github/repos?owner=missing-org")
        _assert_problem_detail(repos_404, 404)

        # Launch github_repo scan with in-memory token
        scan_resp = client.post(
            "/api/v1/scans",
            json={
                "target_type": "github_repo",
                "target": "https://github.com/octocat/payments",
                "github_token": secret_pat,
            },
        )
        assert scan_resp.status_code == 202
        scan_id = scan_resp.json()["scan_id"]
        completed = _wait_for_scan_terminal(client, scan_id)
        assert completed["status"] == "COMPLETED"
        assert completed["findings_count"] >= 1

        # Verify temp clone directory was cleaned up in finally
        assert not (settings.cache_dir / scan_id).exists()

        # Verify github_token was received in memory but NEVER persisted anywhere in SQLite
        assert secret_pat in observed_tokens
        with sqlite3.connect(settings.db_path) as conn:
            dump = "\n".join(conn.iterdump())
        assert secret_pat not in dump


def test_cancel_scan_and_delete_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started_event = asyncio.Event()

    async def slow_scan_repository(
        repo_path: Path,
        max_commits: int = 500,
        include_low_confidence: bool = False,
        scan_working_tree: bool = True,
        repository_label: str = "",
        cancel_event: asyncio.Event | None = None,
        on_progress: Any = None,
    ) -> ScanResult:
        if on_progress is not None:
            await on_progress(
                ScanProgressEvent(
                    stage="scanning_history",
                    message="Scanning commits...",
                    commits_scanned=1,
                    total_commits=10,
                )
            )
        started_event.set()
        assert cancel_event is not None
        await cancel_event.wait()
        return ScanResult(
            repository_label=repository_label or repo_path.name,
            repo_path=str(repo_path),
            repo_type="git",
            commits_scanned=1,
            total_commits=10,
            cancelled=True,
        )

    monkeypatch.setattr("backend.main.scan_repository", slow_scan_repository)

    local_dir = tmp_path / "slow_repo"
    local_dir.mkdir()
    app = create_app(_make_settings(tmp_path))

    with TestClient(app) as client:
        start_resp = client.post(
            "/api/v1/scans",
            json={"target_type": "local", "target": str(local_dir)},
        )
        assert start_resp.status_code == 202
        scan_id = start_resp.json()["scan_id"]

        # Wait briefly until background task reaches slow_scan_repository
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not started_event.is_set():
            time.sleep(0.02)

        cancel_resp = client.post(f"/api/v1/scans/{scan_id}/cancel")
        assert cancel_resp.status_code == 200
        cancel_body = cancel_resp.json()
        assert cancel_body["cancelled"] is True
        assert cancel_body["status"] == "CANCELLED"

        completed = _wait_for_scan_terminal(client, scan_id)
        assert completed["status"] == "CANCELLED"

        del_resp = client.delete(f"/api/v1/scans/{scan_id}")
        assert del_resp.status_code == 200
        assert del_resp.json()["deleted"] is True

        after_del = client.get(f"/api/v1/scans/{scan_id}")
        _assert_problem_detail(after_del, 404)


def test_websocket_streams_live_and_completed_snapshots(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)

    with TestClient(app) as client:
        start_resp = client.post(
            "/api/v1/scans",
            json={"target_type": "demo", "target": "demo"},
        )
        assert start_resp.status_code == 202
        scan_id = start_resp.json()["scan_id"]

        received_events: list[dict[str, Any]] = []
        with client.websocket_connect(f"/ws/scans/{scan_id}") as ws:
            while True:
                try:
                    msg = ws.receive_json()
                except Exception:
                    break
                received_events.append(msg)
                if msg.get("status") in {"COMPLETED", "CANCELLED", "FAILED"}:
                    break

        assert received_events
        assert received_events[0]["type"] == "snapshot"
        assert received_events[-1]["status"] == "COMPLETED"

        # Connecting after completion still receives initial completed snapshot cleanly
        with client.websocket_connect(f"/ws/scans/{scan_id}") as ws_after:
            snapshot = ws_after.receive_json()
            assert snapshot["type"] == "snapshot"
            assert snapshot["status"] == "COMPLETED"
            assert snapshot["findings_count"] >= 2


def test_spa_mount_serves_frontend_without_intercepting_api(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, with_frontend=True))
    with TestClient(app) as client:
        root = client.get("/")
        assert root.status_code == 200
        assert "LeakWatch SPA" in root.text

        spa_route = client.get("/scans/abc123")
        assert spa_route.status_code == 200
        assert "LeakWatch SPA" in spa_route.text

        api_404 = client.get("/api/v1/nonexistent-endpoint")
        _assert_problem_detail(api_404, 404)


def test_local_valid_directory_scan_filters_and_ws_unknown_scan(tmp_path: Path) -> None:
    local_repo = tmp_path / "local_project"
    local_repo.mkdir()
    (local_repo / "settings.py").write_text(
        'STRIPE_KEY = "' + "sk_" + 'live_Synth51N9xYzAbCdEfGhIjKlMn"\n',
        encoding="utf-8",
    )

    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        start_resp = client.post(
            "/api/v1/scans",
            json={"target_type": "local", "target": str(local_repo)},
        )
        assert start_resp.status_code == 202
        scan_id = start_resp.json()["scan_id"]
        completed = _wait_for_scan_terminal(client, scan_id)
        assert completed["status"] == "COMPLETED"
        assert completed["repo_type"] == "directory"
        assert completed["working_tree_count"] >= 1

        # Search query and filter validation
        q_resp = client.get(f"/api/v1/scans/{scan_id}/findings?q=settings.py&confidence=HIGH")
        assert q_resp.status_code == 200
        assert len(q_resp.json()["findings"]) >= 1

        bad_filter = client.get(f"/api/v1/scans/{scan_id}/findings?status=BOGUS")
        _assert_problem_detail(bad_filter, 400)

        # Cancel on already completed scan returns clean non-cancelled completed state
        cancel_done = client.post(f"/api/v1/scans/{scan_id}/cancel")
        assert cancel_done.status_code == 200
        assert cancel_done.json()["status"] == "COMPLETED"
        assert cancel_done.json()["cancelled"] is False

        # Cancel on missing scan returns 404 RFC 7807
        _assert_problem_detail(client.post("/api/v1/scans/missing-id/cancel"), 404)

        # Unknown WebSocket scan_id receives 404 error event and closes
        with client.websocket_connect("/ws/scans/missing-id") as ws:
            err_msg = ws.receive_json()
            assert err_msg["type"] == "error"
            assert err_msg["status"] == 404


def test_github_scan_failure_scrubs_token_and_cleans_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_pat = "ghp_" + "FailSecretToken987654321"

    async def fake_fetch_repo_info(owner: str, repo: str, token: str | None = None) -> GitHubRepoInfo:
        return GitHubRepoInfo(
            full_name=f"{owner}/{repo}",
            description=None,
            html_url=f"https://github.com/{owner}/{repo}",
            clone_url=f"https://github.com/{owner}/{repo}.git",
            default_branch="main",
            stars=0,
            updated_at="2026-10-01T00:00:00Z",
            is_fork=False,
            archived=False,
        )

    async def failing_clone(
        clone_url: str,
        dest_dir: Path,
        max_commits: int = 500,
        token: str | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> Path:
        dest_dir.mkdir(parents=True, exist_ok=True)
        (dest_dir / "partial.txt").write_text("partial", encoding="utf-8")
        raise GitHubApiError(
            502,
            "Git repository clone failed",
            f"remote rejected token {token}",
        )

    monkeypatch.setattr("backend.main.fetch_repo_info", fake_fetch_repo_info)
    monkeypatch.setattr("backend.main.clone_public_repo", failing_clone)

    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/scans",
            json={
                "target_type": "github_repo",
                "target": "octocat/private-fail",
                "github_token": secret_pat,
            },
        )
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]
        failed = _wait_for_scan_terminal(client, scan_id)
        assert failed["status"] == "FAILED"
        assert secret_pat not in (failed.get("error_message") or "")
        assert "[REDACTED]" in (failed.get("error_message") or "")
        assert not (settings.cache_dir / scan_id).exists()


def test_scrub_secret_redacts_raw_url_and_basic_auth() -> None:
    secret_pat = "ghp_" + "ScrubUnitToken1234567890"
    b64_basic = base64.b64encode(f"x-access-token:{secret_pat}".encode("utf-8")).decode("ascii")
    raw = (
        f"clone failed for https://x-access-token:{secret_pat}@github.com/octocat/repo.git "
        f"with header Basic {b64_basic} and raw token {secret_pat}"
    )

    scrubbed = _scrub_secret(raw, secret_pat)

    assert secret_pat not in scrubbed
    assert b64_basic not in scrubbed
    assert "x-access-token:" not in scrubbed
    assert "https://[REDACTED]@github.com/octocat/repo.git" in scrubbed
    assert "Basic [REDACTED]" in scrubbed
    assert "raw token [REDACTED]" in scrubbed


def test_github_scan_unexpected_exception_scrubs_token_in_error_and_logs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_pat = "ghp_" + "UnexpectedCrashSecret987654"
    b64_basic = base64.b64encode(f"x-access-token:{secret_pat}".encode("utf-8")).decode("ascii")

    async def fake_fetch_repo_info(owner: str, repo: str, token: str | None = None) -> GitHubRepoInfo:
        return GitHubRepoInfo(
            full_name=f"{owner}/{repo}",
            description=None,
            html_url=f"https://github.com/{owner}/{repo}",
            clone_url=f"https://github.com/{owner}/{repo}.git",
            default_branch="main",
            stars=0,
            updated_at="2026-10-01T00:00:00Z",
            is_fork=False,
            archived=False,
        )

    async def crashing_clone(
        clone_url: str,
        dest_dir: Path,
        max_commits: int = 500,
        token: str | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> Path:
        raise RuntimeError(
            f"unexpected crash on https://x-access-token:{token}@github.com/octocat/repo.git "
            f"auth={b64_basic} token={token}"
        )

    monkeypatch.setattr("backend.main.fetch_repo_info", fake_fetch_repo_info)
    monkeypatch.setattr("backend.main.clone_public_repo", crashing_clone)

    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with caplog.at_level(logging.ERROR, logger="leakwatch.api"):
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/scans",
                json={
                    "target_type": "github_repo",
                    "target": "octocat/unexpected-crash",
                    "github_token": secret_pat,
                },
            )
            assert resp.status_code == 202
            scan_id = resp.json()["scan_id"]
            failed = _wait_for_scan_terminal(client, scan_id)

    err_msg = failed.get("error_message") or ""
    assert failed["status"] == "FAILED"
    assert secret_pat not in err_msg
    assert b64_basic not in err_msg
    assert "x-access-token:" not in err_msg
    assert "[REDACTED]" in err_msg

    log_output = "\n".join(record.getMessage() for record in caplog.records)
    assert secret_pat not in log_output
    assert b64_basic not in log_output
    assert "x-access-token:" not in log_output
    assert "[REDACTED]" in log_output
    assert all(record.exc_info is None for record in caplog.records)


def test_ws_closes_cleanly_when_scan_deleted_mid_stream(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    local_repo = tmp_path / "slow_repo"
    local_repo.mkdir()
    (local_repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

    async def blocking_scan_repository(*args: Any, **kwargs: Any) -> ScanResult:
        await asyncio.sleep(10.0)
        return ScanResult(
            findings=[],
            timeline=[],
            commits_scanned=0,
            files_scanned=0,
            repo_type="directory",
        )

    real_wait_for = asyncio.wait_for

    async def fast_poll_wait_for(coro: Any, timeout: float | None = None) -> Any:
        adjusted = 0.05 if timeout == 15.0 else timeout
        return await real_wait_for(coro, timeout=adjusted)

    monkeypatch.setattr("backend.main.scan_repository", blocking_scan_repository)
    monkeypatch.setattr("backend.main.asyncio.wait_for", fast_poll_wait_for)

    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        start_resp = client.post(
            "/api/v1/scans",
            json={"target_type": "local", "target": str(local_repo)},
        )
        assert start_resp.status_code == 202
        scan_id = start_resp.json()["scan_id"]

        with client.websocket_connect(f"/ws/scans/{scan_id}") as ws:
            initial = ws.receive_json()
            assert initial["type"] == "snapshot"
            assert initial["scan_id"] == scan_id

            assert app.state.db.delete_scan(scan_id) is True

            err_msg: dict[str, Any] | None = None
            for _ in range(5):
                msg = ws.receive_json()
                if msg["type"] == "error":
                    err_msg = msg
                    break
            assert err_msg is not None
            assert err_msg["status"] == 404

            with pytest.raises(WebSocketDisconnect) as exc_info:
                ws.receive_json()
            assert exc_info.value.code == 4404

