"""Hermetic tests for LeakWatch GitHub REST API client and isolated clone manager."""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path

import httpx
import pytest

from backend.config import get_settings
from backend.engine.git_scanner import scan_repository
from backend.engine.github_client import (
    GitHubApiError,
    GitHubRepoInfo,
    cleanup_clone_dir,
    clone_public_repo,
    fetch_repo_info,
    get_scan_cache_dir,
    list_owner_repos,
    parse_github_repo,
)
from scripts.seed_demo_repo import seed_demo_repo


def _git(repo_dir: Path, *args: str) -> str:
    """Run a synchronous git command inside a repository directory."""
    result = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def test_parse_github_repo_variants() -> None:
    """Handles slug and HTTPS GitHub URLs and rejects invalid inputs."""
    assert parse_github_repo("owner/repo") == ("owner", "repo")
    assert parse_github_repo("  owner/repo.git  ") == ("owner", "repo")
    assert parse_github_repo("https://github.com/owner/repo") == ("owner", "repo")
    assert parse_github_repo("https://github.com/owner/repo/") == ("owner", "repo")
    assert parse_github_repo("https://github.com/owner/repo.git") == ("owner", "repo")
    assert parse_github_repo("http://github.com/my-org/my.repo_1") == ("my-org", "my.repo_1")

    invalid_inputs = [
        "",
        "   ",
        "only-owner",
        "https://gitlab.com/owner/repo",
        "https://github.com/owner",
        "owner/repo/extra",
        "https://github.com/owner/repo/tree/main",
        "owner/..",
        "../repo",
        "owner/repo?tab=readme",
    ]
    for raw in invalid_inputs:
        with pytest.raises(ValueError):
            parse_github_repo(raw)


async def test_list_owner_repos_falls_back_from_orgs_to_users() -> None:
    """Falls back from /orgs/{owner}/repos 404 to /users/{owner}/repos and maps GitHubRepoInfo."""
    seen_paths: list[str] = []
    seen_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        seen_headers.append(dict(request.headers))
        if request.url.path == "/orgs/dhruv/repos":
            return httpx.Response(404, json={"message": "Not Found"})
        if request.url.path == "/users/dhruv/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "dhruv/leakwatch-demo",
                        "description": "Demo repository",
                        "html_url": "https://github.com/dhruv/leakwatch-demo",
                        "clone_url": "https://github.com/dhruv/leakwatch-demo.git",
                        "default_branch": "main",
                        "stargazers_count": 42,
                        "updated_at": "2026-11-30T10:00:00Z",
                        "fork": False,
                        "archived": False,
                        "private": False,
                    },
                    {
                        "full_name": "dhruv/forked-tool",
                        "description": None,
                        "html_url": "https://github.com/dhruv/forked-tool",
                        "clone_url": "https://github.com/dhruv/forked-tool.git",
                        "default_branch": "master",
                        "stargazers_count": 7,
                        "updated_at": "2026-10-01T00:00:00Z",
                        "fork": True,
                        "archived": True,
                        "private": False,
                    },
                    {
                        "full_name": "dhruv/secret-private",
                        "description": "Should be filtered out",
                        "html_url": "https://github.com/dhruv/secret-private",
                        "clone_url": "https://github.com/dhruv/secret-private.git",
                        "default_branch": "main",
                        "stargazers_count": 0,
                        "updated_at": "2026-10-01T00:00:00Z",
                        "fork": False,
                        "archived": False,
                        "private": True,
                    },
                ],
            )
        return httpx.Response(500, json={"message": "Unexpected path"})

    transport = httpx.MockTransport(handler)
    repos = await list_owner_repos("dhruv", token="ghp_test_token_123", transport=transport)

    assert seen_paths == ["/orgs/dhruv/repos", "/users/dhruv/repos"]
    for hdrs in seen_headers:
        assert hdrs.get("accept") == "application/vnd.github+json"
        assert hdrs.get("authorization") == "Bearer ghp_test_token_123"

    assert len(repos) == 2
    assert all(isinstance(r, GitHubRepoInfo) for r in repos)
    assert repos[0] == GitHubRepoInfo(
        full_name="dhruv/leakwatch-demo",
        description="Demo repository",
        html_url="https://github.com/dhruv/leakwatch-demo",
        clone_url="https://github.com/dhruv/leakwatch-demo.git",
        default_branch="main",
        stars=42,
        updated_at="2026-11-30T10:00:00Z",
        is_fork=False,
        archived=False,
    )
    assert repos[1].is_fork is True
    assert repos[1].archived is True
    assert repos[1].description is None


async def test_list_owner_repos_org_direct_and_not_found() -> None:
    """Uses /orgs/{owner}/repos directly when found, and raises 404 if both org and user 404."""

    def org_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/orgs/acme/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "acme/api",
                        "description": "Core API",
                        "html_url": "https://github.com/acme/api",
                        "clone_url": "https://github.com/acme/api.git",
                        "default_branch": "main",
                        "stargazers_count": 100,
                        "updated_at": "2026-11-29T12:00:00Z",
                        "fork": False,
                        "archived": False,
                    }
                ],
            )
        return httpx.Response(404, json={"message": "Should not reach users endpoint"})

    repos = await list_owner_repos("acme", transport=httpx.MockTransport(org_handler))
    assert len(repos) == 1
    assert repos[0].full_name == "acme/api"

    def missing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"message": "Not Found"})

    with pytest.raises(GitHubApiError) as exc_info:
        await list_owner_repos("nobody-here", transport=httpx.MockTransport(missing_handler))
    assert exc_info.value.status_code == 404
    assert "nobody-here" in exc_info.value.detail


async def test_github_rate_limit_raises_structured_error() -> None:
    """403 rate-limit and 429 responses raise GitHubApiError(status_code=429) without leaking tokens."""
    secret_token = "ghp_super_secret_do_not_leak_999"

    def rate_limit_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1796000000"},
            json={"message": "API rate limit exceeded for 127.0.0.1."},
        )

    with pytest.raises(GitHubApiError) as exc_info:
        await list_owner_repos(
            "dhruv",
            token=secret_token,
            transport=httpx.MockTransport(rate_limit_handler),
        )
    assert exc_info.value.status_code == 429
    assert exc_info.value.title
    assert "rate limit" in exc_info.value.detail.lower()
    assert secret_token not in exc_info.value.detail
    assert secret_token not in str(exc_info.value)

    def explicit_429_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"message": "Too many requests"})

    with pytest.raises(GitHubApiError) as exc_429:
        await fetch_repo_info(
            "dhruv",
            "demo",
            token=secret_token,
            transport=httpx.MockTransport(explicit_429_handler),
        )
    assert exc_429.value.status_code == 429
    assert secret_token not in str(exc_429.value)


async def test_fetch_repo_info_success_and_404() -> None:
    """fetch_repo_info returns mapped GitHubRepoInfo on 200 and raises 404 GitHubApiError on missing."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/octocat/hello-world":
            return httpx.Response(
                200,
                json={
                    "full_name": "octocat/hello-world",
                    "description": "First repo",
                    "html_url": "https://github.com/octocat/hello-world",
                    "clone_url": "https://github.com/octocat/hello-world.git",
                    "default_branch": "main",
                    "stargazers_count": 250,
                    "updated_at": "2026-11-01T00:00:00Z",
                    "fork": False,
                    "archived": False,
                },
            )
        return httpx.Response(404, json={"message": "Not Found"})

    transport = httpx.MockTransport(handler)
    info = await fetch_repo_info("octocat", "hello-world", transport=transport)
    assert info.full_name == "octocat/hello-world"
    assert info.stars == 250
    assert info.clone_url == "https://github.com/octocat/hello-world.git"

    with pytest.raises(GitHubApiError) as exc_info:
        await fetch_repo_info("octocat", "missing", transport=transport)
    assert exc_info.value.status_code == 404
    assert "octocat/missing" in exc_info.value.detail


async def test_clone_public_repo_uses_depth_and_handles_local_file_remote(tmp_path: Path) -> None:
    """Clones local file:// remote as bare repo with --depth=2 and verifies cleanup pattern."""
    source_dir = seed_demo_repo(tmp_path / "source-demo")
    settings = get_settings()
    assert settings.default_max_commits == 500
    assert get_scan_cache_dir(settings, "scan-abc") == settings.cache_dir / "scan-abc"

    dest_dir = tmp_path / "cache" / "scan-1" / "repo.git"
    cloned = await clone_public_repo(
        source_dir.as_uri(),
        dest_dir,
        max_commits=2,
    )

    assert cloned == dest_dir
    assert (dest_dir / "HEAD").is_file()
    assert (dest_dir / "objects").is_dir()
    commit_count = int(_git(dest_dir, "rev-list", "--count", "HEAD"))
    assert commit_count == 2

    cleanup_clone_dir(dest_dir.parent)
    assert not dest_dir.parent.exists()

    # max_commits=0 clones full history (all 6 commits from demo repo)
    full_dest = tmp_path / "cache" / "scan-full" / "repo.git"
    await clone_public_repo(source_dir.as_uri(), full_dest, max_commits=0)
    full_count = int(_git(full_dest, "rev-list", "--count", "HEAD"))
    assert full_count == 6
    cleanup_clone_dir(full_dest.parent)
    assert not full_dest.parent.exists()


async def test_clone_public_repo_fails_fast_redacts_token_and_cancels(tmp_path: Path) -> None:
    """Missing remote fails fast without prompt hang, cleans partial dir, redacts token, and honors cancel."""
    secret_token = "ghp_" + "SecretTokenNeverExpose123"
    bad_remote = (tmp_path / f"missing-{secret_token}").as_uri()
    dest_dir = tmp_path / "cache" / "bad-scan" / "repo.git"

    with pytest.raises(GitHubApiError) as exc_info:
        await clone_public_repo(
            bad_remote,
            dest_dir,
            max_commits=10,
            token=secret_token,
        )

    assert secret_token not in exc_info.value.detail
    assert secret_token not in str(exc_info.value)
    assert not dest_dir.exists()

    # Pre-cancelled event aborts immediately with CancelledError
    cancel_event = asyncio.Event()
    cancel_event.set()
    source_dir = seed_demo_repo(tmp_path / "source-cancel")
    cancel_dest = tmp_path / "cache" / "cancelled-scan" / "repo.git"
    with pytest.raises(asyncio.CancelledError):
        await clone_public_repo(
            source_dir.as_uri(),
            cancel_dest,
            max_commits=2,
            cancel_event=cancel_event,
        )
    assert not cancel_dest.exists()


async def test_github_auth_forbidden_and_network_errors() -> None:
    """Maps 401, non-rate-limit 403, and httpx transport errors into GitHubApiError safely."""
    secret_token = "ghp_BadTokenSecretValue"

    def unauth_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Bad credentials"})

    with pytest.raises(GitHubApiError) as exc_401:
        await fetch_repo_info("octocat", "hello", token=secret_token, transport=httpx.MockTransport(unauth_handler))
    assert exc_401.value.status_code == 401
    assert secret_token not in str(exc_401.value)

    def forbidden_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, headers={"x-ratelimit-remaining": "59"}, json={"message": "Resource not accessible"})

    with pytest.raises(GitHubApiError) as exc_403:
        await list_owner_repos("octocat", token=secret_token, transport=httpx.MockTransport(forbidden_handler))
    assert exc_403.value.status_code == 403

    def network_error_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"Connection failed with {secret_token}", request=request)

    with pytest.raises(GitHubApiError) as exc_net:
        await fetch_repo_info("octocat", "hello", token=secret_token, transport=httpx.MockTransport(network_error_handler))
    assert exc_net.value.status_code == 502
    assert secret_token not in exc_net.value.detail


async def test_cloned_bare_repo_is_scannable_end_to_end(tmp_path: Path) -> None:
    """Bare clone produced by clone_public_repo can be scanned by scan_repository and cleaned up."""
    source_dir = seed_demo_repo(tmp_path / "source-e2e")
    clone_dir = tmp_path / "cache" / "e2e-scan" / "repo.git"
    try:
        await clone_public_repo(source_dir.as_uri(), clone_dir, max_commits=0)
        result = await scan_repository(clone_dir, max_commits=0, repository_label="demo/e2e")
        assert result.is_bare is True
        assert result.commits_scanned == 6
        assert any(f.status == "ZOMBIE" for f in result.findings)
        assert any(f.status == "ACTIVE" for f in result.findings)
    finally:
        cleanup_clone_dir(clone_dir.parent)
    assert not clone_dir.parent.exists()
