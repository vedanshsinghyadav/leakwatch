"""Tests for LeakWatch async git history, HEAD-first & zombie-secret scanner."""

from __future__ import annotations

import asyncio
import os
import subprocess
from pathlib import Path

import pytest

from backend.engine.git_scanner import (
    ScanFindingRecord,
    ScanProgressEvent,
    ScanResult,
    scan_repository,
)
from scripts.seed_demo_repo import seed_demo_repo


def _git(repo_dir: Path, *args: str) -> str:
    """Run a synchronous git command inside a test repository."""
    result = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _init_git_repo(repo_dir: Path) -> None:
    """Initialize a clean local git repository with local author identity."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.name", "Test Engineer")
    _git(repo_dir, "config", "user.email", "test@leakwatch.local")


async def test_demo_repo_detects_active_and_zombie_accurately(tmp_path: Path) -> None:
    """Demo repo detects deleted .env/token as ZOMBIE, live secrets as ACTIVE, and suppresses test mocks."""
    demo_dir = seed_demo_repo(tmp_path / "demo-repo")
    # Calling seed_demo_repo again should be idempotent
    assert seed_demo_repo(demo_dir) == demo_dir

    progress_events: list[ScanProgressEvent] = []

    async def on_progress(event: ScanProgressEvent) -> None:
        progress_events.append(event)

    result = await scan_repository(
        demo_dir,
        max_commits=500,
        include_low_confidence=False,
        scan_working_tree=True,
        repository_label="demo-repo",
        on_progress=on_progress,
    )

    assert isinstance(result, ScanResult)
    assert result.cancelled is False
    assert result.repo_type == "git"
    assert result.commits_scanned == 6
    assert result.files_scanned > 0
    assert len(progress_events) > 0
    assert len(result.timeline) == 6
    assert len(result.provider_breakdown) > 0

    # Mock strings in tests/test_auth.py must be suppressed when include_low_confidence=False
    assert not any(f.file_path == "tests/test_auth.py" for f in result.findings)

    # .env AWS key and Postgres URI were added in commit 2 and deleted in commit 4 -> ZOMBIE
    env_zombies = [f for f in result.findings if f.file_path == ".env"]
    assert {f.rule_id for f in env_zombies} >= {"aws-access-key-id", "database-uri-credentials"}
    for finding in env_zombies:
        assert isinstance(finding, ScanFindingRecord)
        assert finding.status == "ZOMBIE"
        assert finding.introduced_commit is not None
        assert finding.removed_commit is not None
        assert finding.introduced_commit != finding.removed_commit

    # GitHub token in src/payments.py removed in commit 4 -> ZOMBIE
    gh_zombies = [
        f
        for f in result.findings
        if f.file_path == "src/payments.py" and f.rule_id == "github-pat"
    ]
    assert len(gh_zombies) == 1
    assert gh_zombies[0].status == "ZOMBIE"
    assert gh_zombies[0].introduced_commit is not None
    assert gh_zombies[0].removed_commit is not None

    # Stripe key in src/payments.py and staging.yml secrets remain live in HEAD -> ACTIVE
    stripe_active = [
        f
        for f in result.findings
        if f.file_path == "src/payments.py" and f.rule_id == "stripe-secret-key"
    ]
    assert len(stripe_active) == 1
    assert stripe_active[0].status == "ACTIVE"
    assert stripe_active[0].branch == "main"

    staging_active = [f for f in result.findings if f.file_path == "config/staging.yml"]
    assert {f.rule_id for f in staging_active} >= {"internal-staging-url", "jwt-signing-secret"}
    assert all(f.status == "ACTIVE" for f in staging_active)

    # Unmasked raw secrets must never appear in stored/returned fields
    raw_secrets = [
        "AKIA" + "SYNTH9X8W7V6U5T4",
        "S3cr3tPass99",
        "sk_" + "live_Synth51N9xYzAbCdEfGhIjKlMn",
        "ghp_" + "Synth9aBcDeFgHiJkLmNoPqRsTuVwXyZ1234",
        "xK9mP2vL8qZ4wR7nB",
    ]
    for finding in result.findings:
        for raw in raw_secrets:
            assert raw not in finding.masked_secret
            assert raw not in finding.line_text
            assert raw not in finding.snippet

    # Verify include_low_confidence=True surfaces suppressed test fixture findings
    with_low = await scan_repository(demo_dir, include_low_confidence=True)
    assert any(
        f.file_path == "tests/test_auth.py" and f.confidence == "LOW"
        for f in with_low.findings
    )


async def test_head_secret_older_than_max_commits_is_still_active(tmp_path: Path) -> None:
    """A live secret committed prior to the max_commits window is still detected as ACTIVE."""
    repo_dir = tmp_path / "old-head-secret"
    _init_git_repo(repo_dir)

    # Commit 1: introduces an active secret that is untouched for 7 subsequent commits
    (repo_dir / "secrets.py").write_text(
        'LEGACY_STRIPE_KEY = "' + "sk_" + 'live_OldHead9xYzAbCdEfGhIjKlMn"\n',
        encoding="utf-8",
    )
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-m", "commit 1: add legacy stripe key")

    for idx in range(2, 9):
        (repo_dir / f"notes_{idx}.md").write_text(f"Release note {idx}\n", encoding="utf-8")
        _git(repo_dir, "add", "-A")
        _git(repo_dir, "commit", "-m", f"commit {idx}: release notes")

    result = await scan_repository(repo_dir, max_commits=3, scan_working_tree=False)
    assert result.commits_scanned == 3
    active_stripe = [
        f
        for f in result.findings
        if f.file_path == "secrets.py" and f.rule_id == "stripe-secret-key"
    ]
    assert len(active_stripe) == 1
    assert active_stripe[0].status == "ACTIVE"
    assert active_stripe[0].branch == "main"


async def test_non_git_directory_falls_back_to_working_tree_scan(tmp_path: Path) -> None:
    """Scanning a plain directory without .git classifies findings as WORKING_TREE."""
    plain_dir = tmp_path / "plain-folder"
    plain_dir.mkdir()
    (plain_dir / "config.py").write_text(
        'OPENAI_KEY = "' + "sk-" + 'proj-9aBcDeFgHiJkLmNoPqRsTuVwXyZ7q8r9s"\n',
        encoding="utf-8",
    )
    (plain_dir / "package-lock.json").write_text(
        '{"integrity": "' + "sk_" + 'live_Synth51N9xYzAbCdEfGhIjKlMn"}\n',
        encoding="utf-8",
    )

    result = await scan_repository(plain_dir)
    assert result.repo_type == "directory"
    assert result.commits_scanned == 0
    assert result.files_scanned == 1
    assert len(result.findings) == 1
    assert result.findings[0].status == "WORKING_TREE"
    assert result.findings[0].file_path == "config.py"
    assert result.findings[0].rule_id == "openai-api-key"


async def test_cancel_event_aborts_scan_cleanly(tmp_path: Path) -> None:
    """Setting cancel_event before or mid-scan aborts cleanly without hanging subprocesses."""
    demo_dir = seed_demo_repo(tmp_path / "cancel-repo")

    # Pre-set cancellation
    pre_cancel = asyncio.Event()
    pre_cancel.set()
    try:
        result = await scan_repository(demo_dir, cancel_event=pre_cancel)
        assert result.cancelled is True
    except asyncio.CancelledError:
        pass

    # Mid-scan cancellation triggered during history streaming
    mid_cancel = asyncio.Event()

    async def cancel_mid_scan(event: ScanProgressEvent) -> None:
        if event.stage == "scanning_history":
            mid_cancel.set()

    mid_result = await scan_repository(
        demo_dir,
        cancel_event=mid_cancel,
        on_progress=cancel_mid_scan,
    )
    assert mid_result.cancelled is True


async def test_modified_working_tree_and_oversized_blob_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Uncommitted modifications are WORKING_TREE and blobs > max_blob_bytes are skipped."""
    repo_dir = seed_demo_repo(tmp_path / "wt-repo")

    # Modify tracked src/app.py in working tree with a new secret
    app_file = repo_dir / "src" / "app.py"
    app_file.write_text(
        app_file.read_text(encoding="utf-8")
        + '\nFALLBACK_SLACK = "' + "xox" + 'b-9182736450-1928374650-AbCdEfGhIjKlMnOpQrStUvWx"\n',
        encoding="utf-8",
    )

    # Write an oversized (> 200 bytes when patched) file in working tree
    (repo_dir / "src" / "huge.py").write_text(
        'BIG_KEY = "' + "sk_" + 'live_Synth51N9xYzAbCdEfGhIjKlMn"\n' + ("# padding\n" * 40),
        encoding="utf-8",
    )

    # First verify normal working-tree scan catches both modified tracked + untracked
    normal_res = await scan_repository(repo_dir, scan_working_tree=True)
    wt_paths = {f.file_path for f in normal_res.findings if f.status == "WORKING_TREE"}
    assert {"src/app.py", "src/huge.py"} <= wt_paths
    # Committed ACTIVE stripe key in src/payments.py should NOT be duplicated as WORKING_TREE
    assert not any(
        f.file_path == "src/payments.py" and f.status == "WORKING_TREE"
        for f in normal_res.findings
    )

    # Now tighten max_blob_bytes via monkeypatch and ensure huge.py is skipped cleanly
    from backend import config as cfg_mod

    base_settings = cfg_mod.get_settings()
    small_settings = cfg_mod.Settings(
        base_dir=base_settings.base_dir,
        db_path=base_settings.db_path,
        cache_dir=base_settings.cache_dir,
        demo_repo_dir=base_settings.demo_repo_dir,
        frontend_dist_dir=base_settings.frontend_dist_dir,
        max_blob_bytes=200,
    )
    monkeypatch.setattr("backend.engine.git_scanner.get_settings", lambda: small_settings)
    monkeypatch.setattr("backend.engine.detector.get_settings", lambda: small_settings)

    capped_res = await scan_repository(repo_dir, scan_working_tree=True)
    assert not any(f.file_path == "src/huge.py" for f in capped_res.findings)


async def test_bare_and_empty_git_repos_and_working_tree_untracked(tmp_path: Path) -> None:
    """Handles bare clones, empty git repos with no HEAD, and uncommitted working-tree files."""
    # Empty repo (no commits yet) with an untracked file
    empty_repo = tmp_path / "empty-repo"
    _init_git_repo(empty_repo)
    (empty_repo / "local.env").write_text(
        "AWS_ACCESS_KEY_ID=" + "AKIA" + "EMPTY9X8W7V6U5T4\n",
        encoding="utf-8",
    )
    empty_res = await scan_repository(empty_repo, scan_working_tree=True)
    assert empty_res.repo_type == "git"
    assert empty_res.commits_scanned == 0
    assert len(empty_res.findings) == 1
    assert empty_res.findings[0].status == "WORKING_TREE"

    # Bare clone of demo repo skips working tree automatically without error
    demo_dir = seed_demo_repo(tmp_path / "src-demo")
    bare_dir = tmp_path / "bare-demo.git"
    subprocess.run(
        ["git", "clone", "--bare", str(demo_dir), str(bare_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    bare_res = await scan_repository(bare_dir, scan_working_tree=True)
    assert bare_res.repo_type == "git"
    assert bare_res.is_bare is True
    assert not any(f.status == "WORKING_TREE" for f in bare_res.findings)
    assert any(f.status == "ACTIVE" for f in bare_res.findings)
    assert any(f.status == "ZOMBIE" for f in bare_res.findings)
