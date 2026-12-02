"""GitHub REST API client for the repo picker and isolated bare clone manager."""

from __future__ import annotations

import asyncio
import base64
import os
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from backend.config import Settings

GITHUB_API_BASE_URL = "https://api.github.com"
_DEFAULT_HTTP_TIMEOUT_SECONDS = 15.0
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_URL_CREDS_RE = re.compile(r"(https?://)([^:@/\s]+:[^@/\s]+@)")


@dataclass(frozen=True)
class GitHubRepoInfo:
    """Normalized metadata for a public GitHub repository."""

    full_name: str
    description: str | None
    html_url: str
    clone_url: str
    default_branch: str
    stars: int
    updated_at: str
    is_fork: bool
    archived: bool


class GitHubApiError(Exception):
    """Structured error raised on GitHub REST API or clone failures."""

    def __init__(self, status_code: int, title: str, detail: str) -> None:
        self.status_code = status_code
        self.title = title
        self.detail = detail
        super().__init__(f"{title}: {detail}" if detail else title)


def _validate_owner(owner: str) -> str:
    """Validate and normalize a GitHub username or organization slug."""
    clean = owner.strip()
    if not clean or not _OWNER_RE.match(clean):
        raise ValueError(f"Invalid GitHub owner or organization name: {owner!r}")
    return clean


def _validate_repo_name(repo: str) -> str:
    """Validate and normalize a GitHub repository name (stripping optional .git)."""
    clean = repo.strip()
    if clean.endswith(".git"):
        clean = clean[:-4]
    if not clean or clean in {".", ".."} or not _REPO_RE.match(clean):
        raise ValueError(f"Invalid GitHub repository name: {repo!r}")
    return clean


def parse_github_repo(value: str) -> tuple[str, str]:
    """Parse `owner/repo` or `https://github.com/owner/repo[.git]` into `(owner, repo)`."""
    if not isinstance(value, str):
        raise ValueError("GitHub repository reference must be a string.")
    raw = value.strip()
    if not raw or "?" in raw or "#" in raw:
        raise ValueError(f"Invalid GitHub repository reference: {value!r}")

    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError(f"Unsupported GitHub URL scheme: {parsed.scheme!r}")
        if parsed.netloc.lower() not in {"github.com", "www.github.com"}:
            raise ValueError(f"Expected a github.com URL, got: {parsed.netloc!r}")
        parts = [part for part in parsed.path.split("/") if part]
        if len(parts) != 2:
            raise ValueError(f"GitHub URL must point to owner/repo: {value!r}")
        owner_raw, repo_raw = parts
    else:
        if ":" in raw or "@" in raw or any(ch.isspace() for ch in raw):
            raise ValueError(f"Invalid GitHub repository slug: {value!r}")
        parts = raw.strip("/").split("/")
        if len(parts) != 2:
            raise ValueError(f"GitHub repository slug must be in 'owner/repo' format: {value!r}")
        owner_raw, repo_raw = parts

    return _validate_owner(owner_raw), _validate_repo_name(repo_raw)


def _build_headers(token: str | None) -> dict[str, str]:
    """Build GitHub REST API request headers without logging or persisting tokens."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "LeakWatch/1.0",
    }
    clean_token = token.strip() if token else ""
    if clean_token:
        headers["Authorization"] = f"Bearer {clean_token}"
    return headers


def redact_secret(text: str, token: str | None) -> str:
    """Scrub any in-memory token or basic-auth credential from error messages."""
    if not text:
        return ""
    sanitized = _URL_CREDS_RE.sub(r"\1[REDACTED]@", text)
    clean_token = token.strip() if token else ""
    if clean_token:
        sanitized = sanitized.replace(clean_token, "[REDACTED]")
        b64_basic = base64.b64encode(f"x-access-token:{clean_token}".encode("utf-8")).decode(
            "ascii"
        )
        sanitized = sanitized.replace(b64_basic, "[REDACTED]")
    return sanitized


_redact_secret = redact_secret


def _extract_error_message(response: httpx.Response) -> str:
    """Extract a readable message from a GitHub API JSON or text error payload."""
    try:
        payload = response.json()
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        msg = payload.get("message")
        if isinstance(msg, str) and msg.strip():
            return msg.strip()
    text = response.text.strip()
    return text[:300] if text else ""


def _format_rate_limit_detail(
    response: httpx.Response,
    api_message: str,
    has_token: bool,
) -> str:
    """Build an informative, token-safe rate-limit error description."""
    reset_raw = response.headers.get("x-ratelimit-reset", "").strip()
    reset_hint = ""
    if reset_raw.isdigit():
        reset_dt = datetime.fromtimestamp(int(reset_raw), tz=timezone.utc)
        reset_hint = f" Resets at {reset_dt.strftime('%Y-%m-%d %H:%M:%SZ')}."
    auth_hint = (
        ""
        if has_token
        else " Provide a GitHub Personal Access Token for a higher rate limit."
    )
    base = api_message or "GitHub API rate limit exceeded."
    return f"{base}{reset_hint}{auth_hint}".strip()


def _raise_for_github_response(
    response: httpx.Response,
    *,
    not_found_title: str,
    not_found_detail: str,
    token: str | None,
) -> None:
    """Translate GitHub REST error responses into structured GitHubApiError exceptions."""
    if response.status_code < 400:
        return

    api_message = _redact_secret(_extract_error_message(response), token)
    has_token = bool(token and token.strip())

    if response.status_code == 404:
        raise GitHubApiError(
            status_code=404,
            title=not_found_title,
            detail=not_found_detail,
        )

    is_rate_limit = response.status_code == 429 or (
        response.status_code == 403
        and (
            response.headers.get("x-ratelimit-remaining") == "0"
            or "rate limit" in api_message.lower()
            or "retry-after" in response.headers
        )
    )
    if is_rate_limit:
        raise GitHubApiError(
            status_code=429,
            title="GitHub API rate limit exceeded",
            detail=_format_rate_limit_detail(response, api_message, has_token),
        )

    if response.status_code == 403:
        raise GitHubApiError(
            status_code=403,
            title="GitHub access forbidden",
            detail=api_message or "Access to the requested GitHub resource was forbidden.",
        )

    if response.status_code == 401:
        raise GitHubApiError(
            status_code=401,
            title="GitHub authentication failed",
            detail="The provided GitHub token was rejected or expired.",
        )

    raise GitHubApiError(
        status_code=response.status_code,
        title="GitHub API error",
        detail=api_message or f"GitHub API returned HTTP {response.status_code}.",
    )


def _map_repo_info(item: dict[str, Any]) -> GitHubRepoInfo:
    """Map a GitHub REST API repository JSON object to GitHubRepoInfo."""
    full_name = str(item.get("full_name") or "")
    description_raw = item.get("description")
    description = str(description_raw) if isinstance(description_raw, str) else None
    html_url = str(item.get("html_url") or "")
    clone_url = str(item.get("clone_url") or "")
    default_branch = str(item.get("default_branch") or "main")
    stars_raw = item.get("stargazers_count")
    stars = int(stars_raw) if isinstance(stars_raw, int) else 0
    updated_at = str(item.get("updated_at") or item.get("pushed_at") or "")
    is_fork = bool(item.get("fork", False))
    archived = bool(item.get("archived", False))

    return GitHubRepoInfo(
        full_name=full_name,
        description=description,
        html_url=html_url,
        clone_url=clone_url,
        default_branch=default_branch,
        stars=stars,
        updated_at=updated_at,
        is_fork=is_fork,
        archived=archived,
    )


async def list_owner_repos(
    owner: str,
    token: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[GitHubRepoInfo]:
    """List public repositories for a GitHub org or user (tries /orgs then /users)."""
    clean_owner = _validate_owner(owner)
    headers = _build_headers(token)

    try:
        async with httpx.AsyncClient(
            base_url=GITHUB_API_BASE_URL,
            headers=headers,
            transport=transport,
            timeout=_DEFAULT_HTTP_TIMEOUT_SECONDS,
            follow_redirects=True,
        ) as client:
            response = await client.get(
                f"/orgs/{clean_owner}/repos",
                params={"per_page": 100, "sort": "updated", "type": "public"},
            )
            if response.status_code == 404:
                response = await client.get(
                    f"/users/{clean_owner}/repos",
                    params={"per_page": 100, "sort": "updated"},
                )
    except httpx.HTTPError as exc:
        raise GitHubApiError(
            status_code=502,
            title="GitHub API request failed",
            detail=_redact_secret(str(exc), token) or "Network error reaching GitHub API.",
        ) from exc

    _raise_for_github_response(
        response,
        not_found_title="GitHub owner not found",
        not_found_detail=f"No GitHub organization or user named '{clean_owner}' was found.",
        token=token,
    )

    try:
        payload = response.json()
    except ValueError as exc:
        raise GitHubApiError(
            status_code=502,
            title="Invalid GitHub API response",
            detail="GitHub API returned non-JSON repository metadata.",
        ) from exc

    if not isinstance(payload, list):
        raise GitHubApiError(
            status_code=502,
            title="Invalid GitHub API response",
            detail="Expected a list of repositories from GitHub API.",
        )

    repos: list[GitHubRepoInfo] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        if item.get("private") is True or item.get("disabled") is True:
            continue
        if not item.get("full_name") or not item.get("clone_url"):
            continue
        repos.append(_map_repo_info(item))
    return repos


async def fetch_repo_info(
    owner: str,
    repo: str,
    token: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> GitHubRepoInfo:
    """Fetch metadata for a single GitHub repository via GET /repos/{owner}/{repo}."""
    clean_owner = _validate_owner(owner)
    clean_repo = _validate_repo_name(repo)
    headers = _build_headers(token)

    try:
        async with httpx.AsyncClient(
            base_url=GITHUB_API_BASE_URL,
            headers=headers,
            transport=transport,
            timeout=_DEFAULT_HTTP_TIMEOUT_SECONDS,
            follow_redirects=True,
        ) as client:
            response = await client.get(f"/repos/{clean_owner}/{clean_repo}")
    except httpx.HTTPError as exc:
        raise GitHubApiError(
            status_code=502,
            title="GitHub API request failed",
            detail=_redact_secret(str(exc), token) or "Network error reaching GitHub API.",
        ) from exc

    _raise_for_github_response(
        response,
        not_found_title="GitHub repository not found",
        not_found_detail=(
            f"GitHub repository '{clean_owner}/{clean_repo}' was not found or is private."
        ),
        token=token,
    )

    try:
        payload = response.json()
    except ValueError as exc:
        raise GitHubApiError(
            status_code=502,
            title="Invalid GitHub API response",
            detail="GitHub API returned non-JSON repository metadata.",
        ) from exc

    if not isinstance(payload, dict):
        raise GitHubApiError(
            status_code=502,
            title="Invalid GitHub API response",
            detail="Expected a repository object from GitHub API.",
        )
    return _map_repo_info(payload)


def get_scan_cache_dir(settings: Settings, scan_id: str) -> Path:
    """Return the isolated temporary clone directory path inside settings.cache_dir."""
    clean_id = scan_id.strip()
    if not clean_id or "/" in clean_id or "\\" in clean_id or clean_id in {".", ".."}:
        raise ValueError(f"Invalid scan_id for cache path: {scan_id!r}")
    return settings.cache_dir / clean_id


def cleanup_clone_dir(path: Path) -> None:
    """Remove a temporary cloned repository directory cleanly."""
    shutil.rmtree(path, ignore_errors=True)


def _clone_env(clone_url: str, token: str | None) -> dict[str, str]:
    """Build subprocess env with GIT_TERMINAL_PROMPT=0 and optional ephemeral HTTPS auth."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"

    parsed = urlparse(clone_url)
    clean_token = token.strip() if token else ""
    if (
        clean_token
        and parsed.scheme.lower() in {"http", "https"}
        and parsed.netloc.lower() in {"github.com", "www.github.com"}
    ):
        b64_auth = base64.b64encode(f"x-access-token:{clean_token}".encode("utf-8")).decode(
            "ascii"
        )
        try:
            existing_count = max(0, int(env.get("GIT_CONFIG_COUNT", "0")))
        except ValueError:
            existing_count = 0
        env["GIT_CONFIG_COUNT"] = str(existing_count + 1)
        env[f"GIT_CONFIG_KEY_{existing_count}"] = f"http.{parsed.scheme.lower()}://{parsed.netloc.lower()}/.extraheader"
        env[f"GIT_CONFIG_VALUE_{existing_count}"] = f"AUTHORIZATION: basic {b64_auth}"
    return env


async def _terminate_proc(proc: asyncio.subprocess.Process) -> None:
    """Immediately kill and reap a child git clone subprocess if still running."""
    if proc.returncode is not None:
        return
    try:
        proc.kill()
    except ProcessLookupError:
        return
    try:
        await proc.wait()
    except ProcessLookupError:
        pass


async def _watch_cancel(
    proc: asyncio.subprocess.Process,
    cancel_event: asyncio.Event | None,
) -> None:
    """Monitor cancel_event and kill the running git clone subprocess when triggered."""
    if cancel_event is None:
        return
    await cancel_event.wait()
    await _terminate_proc(proc)


async def clone_public_repo(
    clone_url: str,
    dest_dir: Path,
    max_commits: int = 500,
    token: str | None = None,
    cancel_event: asyncio.Event | None = None,
) -> Path:
    """Clone a repository as an isolated bare repo with optional commit depth and cancellation."""
    if cancel_event is not None and cancel_event.is_set():
        raise asyncio.CancelledError

    parsed = urlparse(clone_url.strip())
    if parsed.scheme.lower() not in {"https", "http", "file"}:
        raise ValueError(f"Unsupported clone URL scheme: {parsed.scheme!r}")
    if max_commits < 0:
        raise ValueError("max_commits must be >= 0")

    clean_url = clone_url.strip()
    existed_before = dest_dir.exists()
    dest_dir.parent.mkdir(parents=True, exist_ok=True)

    cmd = ["git", "clone", "--bare"]
    if max_commits > 0:
        cmd.append(f"--depth={max_commits}")
    cmd.extend(["--", clean_url, str(dest_dir)])

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_clone_env(clean_url, token),
    )
    watcher = asyncio.create_task(_watch_cancel(proc, cancel_event))
    try:
        _, stderr_bytes = await proc.communicate()
        if cancel_event is not None and cancel_event.is_set():
            if not existed_before:
                cleanup_clone_dir(dest_dir)
            raise asyncio.CancelledError
    except asyncio.CancelledError:
        await _terminate_proc(proc)
        if not existed_before:
            cleanup_clone_dir(dest_dir)
        raise
    finally:
        watcher.cancel()
        try:
            await watcher
        except asyncio.CancelledError:
            pass

    if proc.returncode != 0:
        if not existed_before:
            cleanup_clone_dir(dest_dir)
        raw_err = stderr_bytes.decode("utf-8", errors="replace").strip()
        safe_err = _redact_secret(raw_err, token)
        lower_err = safe_err.lower()
        status_code = (
            404
            if (
                "not found" in lower_err
                or "does not exist" in lower_err
                or "could not read username" in lower_err
            )
            else 502
        )
        raise GitHubApiError(
            status_code=status_code,
            title="Git repository clone failed",
            detail=safe_err or "Failed to clone the requested repository.",
        )

    return dest_dir
