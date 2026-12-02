"""Async git history, HEAD-first snapshot, zombie-secret, and working-tree scanner."""

from __future__ import annotations

import asyncio
import dataclasses
import os
import re
import textwrap
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backend.config import Settings, get_settings
from backend.engine.detector import (
    DetectionMatch,
    is_binary_bytes,
    scan_text_lines,
    should_skip_path,
)

_COMMIT_SENTINEL = "__LEAKWATCH_COMMIT__"
_FIELD_SEP = "\x1f"
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_DIFF_HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")

_SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

_STATUS_ORDER: dict[str, int] = {
    "ACTIVE": 0,
    "WORKING_TREE": 1,
    "ZOMBIE": 2,
}


@dataclass(frozen=True)
class ScanFindingRecord:
    """Lifecycle-correlated secret finding produced by the repository scanner."""

    rule_id: str
    rule_name: str
    category: str
    provider: str
    severity: str
    blast_radius: str
    remediation_steps: tuple[str, ...]
    docs_url: str
    file_path: str
    line_number: int
    masked_secret: str
    fingerprint: str
    entropy: float
    confidence: str
    confidence_reason: str
    snippet: str
    line_text: str
    status: str  # "ACTIVE" | "ZOMBIE" | "WORKING_TREE"
    branch: str | None = None
    branches: tuple[str, ...] = ()
    commit_sha: str | None = None
    introduced_commit: str | None = None
    introduced_at: str | None = None
    removed_commit: str | None = None
    removed_at: str | None = None
    author_name: str | None = None
    author_email: str | None = None
    commit_message: str | None = None


@dataclass(frozen=True)
class ScanProgressEvent:
    """Real-time progress telemetry emitted while scanning a repository."""

    stage: str
    message: str
    commits_scanned: int = 0
    total_commits: int = 0
    files_scanned: int = 0
    findings_count: int = 0
    finding_preview: dict[str, Any] | None = None


@dataclass
class ScanResult:
    """Complete repository audit result including findings, timeline, and provider breakdown."""

    repository_label: str
    repo_path: str
    repo_type: str  # "git" | "directory"
    is_bare: bool = False
    default_branch: str | None = None
    commits_scanned: int = 0
    total_commits: int = 0
    files_scanned: int = 0
    findings: list[ScanFindingRecord] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    provider_breakdown: list[dict[str, Any]] = field(default_factory=list)
    cancelled: bool = False


@dataclass
class _CommitMeta:
    """Parsed metadata header for a single git commit."""

    sha: str
    author_name: str
    author_email: str
    timestamp: str
    message: str


@dataclass
class _LiveMatchInfo:
    """Ground-truth match observed in HEAD or live branch tips."""

    match: DetectionMatch
    branches: list[str] = field(default_factory=list)


@dataclass
class _HistoryRecord:
    """Accumulated introduction/removal lifecycle events across git history."""

    match: DetectionMatch
    introduced_commit: str | None = None
    introduced_at: str | None = None
    removed_commit: str | None = None
    removed_at: str | None = None
    author_name: str | None = None
    author_email: str | None = None
    commit_message: str | None = None


@dataclass
class _HunkState:
    """Diff hunk accumulator for a single file inside a commit or working-tree diff."""

    old_path: str
    new_path: str
    old_line: int = 0
    new_line: int = 0
    added_lines: list[tuple[int, str]] = field(default_factory=list)
    removed_lines: list[tuple[int, str]] = field(default_factory=list)
    is_binary: bool = False
    is_oversized: bool = False


def _git_env() -> dict[str, str]:
    """Build subprocess environment preventing interactive git credential prompts."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    return env


def _is_cancelled(cancel_event: asyncio.Event | None) -> bool:
    """Return True when a cancellation event has been triggered."""
    return cancel_event is not None and cancel_event.is_set()


async def _terminate_proc(proc: asyncio.subprocess.Process) -> None:
    """Immediately kill and reap a child subprocess if it is still running."""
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
    """Monitor cancel_event and kill proc promptly if cancellation is requested."""
    if cancel_event is None:
        return
    await cancel_event.wait()
    await _terminate_proc(proc)


async def _run_git_bytes(
    repo_path: Path,
    args: list[str],
    cancel_event: asyncio.Event | None = None,
    stdin_data: bytes | None = None,
) -> tuple[int, bytes, bytes]:
    """Execute a git subprocess asynchronously with cancellation support."""
    if _is_cancelled(cancel_event):
        raise asyncio.CancelledError

    proc = await asyncio.create_subprocess_exec(
        "git",
        "-c",
        "core.quotePath=false",
        *args,
        cwd=repo_path,
        stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_git_env(),
    )
    watcher = asyncio.create_task(_watch_cancel(proc, cancel_event))
    try:
        stdout, stderr = await proc.communicate(input=stdin_data)
        if _is_cancelled(cancel_event):
            raise asyncio.CancelledError
        return proc.returncode or 0, stdout, stderr
    except asyncio.CancelledError:
        await _terminate_proc(proc)
        raise
    finally:
        watcher.cancel()
        try:
            await watcher
        except asyncio.CancelledError:
            pass


async def _emit(
    on_progress: Callable[[ScanProgressEvent], Awaitable[None]] | None,
    event: ScanProgressEvent,
) -> None:
    """Invoke progress callback if registered."""
    if on_progress is not None:
        await on_progress(event)


def _finding_preview(record: ScanFindingRecord) -> dict[str, Any]:
    """Build a secret-safe summary dictionary for live progress streaming."""
    return {
        "rule_id": record.rule_id,
        "provider": record.provider,
        "severity": record.severity,
        "status": record.status,
        "file_path": record.file_path,
        "line_number": record.line_number,
        "masked_secret": record.masked_secret,
        "fingerprint": record.fingerprint,
        "confidence": record.confidence,
    }


def _record_from_match(
    match: DetectionMatch,
    *,
    status: str,
    branch: str | None = None,
    branches: tuple[str, ...] = (),
    commit_sha: str | None = None,
    introduced_commit: str | None = None,
    introduced_at: str | None = None,
    removed_commit: str | None = None,
    removed_at: str | None = None,
    author_name: str | None = None,
    author_email: str | None = None,
    commit_message: str | None = None,
) -> ScanFindingRecord:
    """Convert a DetectionMatch into a lifecycle-annotated ScanFindingRecord."""
    return ScanFindingRecord(
        rule_id=match.rule_id,
        rule_name=match.rule_name,
        category=match.category,
        provider=match.provider,
        severity=match.severity,
        blast_radius=match.blast_radius,
        remediation_steps=match.remediation_steps,
        docs_url=match.docs_url,
        file_path=match.file_path,
        line_number=match.line_number,
        masked_secret=match.masked_secret,
        fingerprint=match.fingerprint,
        entropy=match.entropy,
        confidence=match.confidence,
        confidence_reason=match.confidence_reason,
        snippet=match.snippet,
        line_text=match.line_text,
        status=status,
        branch=branch,
        branches=branches,
        commit_sha=commit_sha,
        introduced_commit=introduced_commit,
        introduced_at=introduced_at,
        removed_commit=removed_commit,
        removed_at=removed_at,
        author_name=author_name,
        author_email=author_email,
        commit_message=commit_message,
    )


def _is_git_repository(repo_path: Path) -> bool:
    """Detect whether repo_path itself is a standard or bare git repository."""
    if (repo_path / ".git").exists():
        return True
    return (repo_path / "HEAD").is_file() and (repo_path / "objects").is_dir()


async def _detect_bare_and_head(
    repo_path: Path,
    cancel_event: asyncio.Event | None,
) -> tuple[bool, bool, str | None]:
    """Return (is_bare, has_head, head_branch_name) for a git repository."""
    rc_bare, out_bare, _ = await _run_git_bytes(
        repo_path, ["rev-parse", "--is-bare-repository"], cancel_event
    )
    is_bare = rc_bare == 0 and out_bare.decode("utf-8", errors="ignore").strip().lower() == "true"

    rc_head, _, _ = await _run_git_bytes(
        repo_path, ["rev-parse", "--verify", "HEAD"], cancel_event
    )
    has_head = rc_head == 0

    head_branch: str | None = None
    if has_head:
        rc_sym, out_sym, _ = await _run_git_bytes(
            repo_path, ["symbolic-ref", "--short", "-q", "HEAD"], cancel_event
        )
        if rc_sym == 0:
            head_branch = out_sym.decode("utf-8", errors="ignore").strip() or "HEAD"
        else:
            head_branch = "HEAD"

    return is_bare, has_head, head_branch


async def _read_blobs_batch(
    repo_path: Path,
    object_ids: list[str],
    cancel_event: asyncio.Event | None,
) -> dict[str, bytes]:
    """Read multiple git blobs efficiently in one `git cat-file --batch` invocation."""
    if not object_ids:
        return {}
    stdin_payload = ("\n".join(object_ids) + "\n").encode("utf-8")
    rc, stdout, _ = await _run_git_bytes(
        repo_path,
        ["cat-file", "--batch"],
        cancel_event,
        stdin_data=stdin_payload,
    )
    if rc != 0:
        return {}

    blobs: dict[str, bytes] = {}
    pos = 0
    total_len = len(stdout)
    while pos < total_len:
        nl = stdout.find(b"\n", pos)
        if nl == -1:
            break
        header = stdout[pos:nl].decode("utf-8", errors="replace")
        pos = nl + 1
        parts = header.split()
        if len(parts) < 3 or parts[1] == "missing":
            continue
        oid, obj_type, size_str = parts[0], parts[1], parts[2]
        try:
            size = int(size_str)
        except ValueError:
            break
        payload = stdout[pos : pos + size]
        pos += size
        if pos < total_len and stdout[pos : pos + 1] == b"\n":
            pos += 1
        if obj_type == "blob":
            blobs[oid] = payload
    return blobs


async def _scan_live_branches(
    repo_path: Path,
    head_branch: str | None,
    settings: Settings,
    include_low_confidence: bool,
    cancel_event: asyncio.Event | None,
) -> tuple[dict[tuple[str, str], _LiveMatchInfo], int]:
    """Step A: Scan HEAD and every branch tip independently of max_commits."""
    rc_refs, out_refs, _ = await _run_git_bytes(
        repo_path,
        ["for-each-ref", "--format=%(refname:short)", "refs/heads"],
        cancel_event,
    )
    branch_names: list[str] = []
    if head_branch:
        branch_names.append(head_branch)
    if rc_refs == 0:
        for line in out_refs.decode("utf-8", errors="replace").splitlines():
            name = line.strip()
            if name and name not in branch_names:
                branch_names.append(name)

    if not branch_names:
        branch_names = ["HEAD"]

    ref_entries: list[tuple[str, str, str]] = []
    unique_oids: list[str] = []
    seen_oids: set[str] = set()

    for ref in branch_names:
        if _is_cancelled(cancel_event):
            raise asyncio.CancelledError
        rc_tree, out_tree, _ = await _run_git_bytes(
            repo_path, ["ls-tree", "-r", "-z", "--long", ref], cancel_event
        )
        if rc_tree != 0:
            continue
        for raw_entry in out_tree.split(b"\x00"):
            if not raw_entry:
                continue
            tab_idx = raw_entry.find(b"\t")
            if tab_idx == -1:
                continue
            meta_parts = raw_entry[:tab_idx].decode("utf-8", errors="replace").split()
            if len(meta_parts) < 4 or meta_parts[1] != "blob":
                continue
            oid = meta_parts[2]
            size_str = meta_parts[3]
            file_path = raw_entry[tab_idx + 1 :].decode("utf-8", errors="replace")
            if should_skip_path(file_path, settings):
                continue
            try:
                blob_size = int(size_str)
            except ValueError:
                continue
            if blob_size <= 0 or blob_size > settings.max_blob_bytes:
                continue
            ref_entries.append((ref, oid, file_path))
            if oid not in seen_oids:
                seen_oids.add(oid)
                unique_oids.append(oid)

    blobs = await _read_blobs_batch(repo_path, unique_oids, cancel_event)

    scan_cache: dict[tuple[str, str], list[DetectionMatch]] = {}
    live_matches: dict[tuple[str, str], _LiveMatchInfo] = {}
    scanned_oid_paths: set[tuple[str, str]] = set()

    for ref, oid, file_path in ref_entries:
        if _is_cancelled(cancel_event):
            raise asyncio.CancelledError
        cache_key = (oid, file_path)
        if cache_key not in scan_cache:
            raw_bytes = blobs.get(oid)
            if raw_bytes is None or len(raw_bytes) > settings.max_blob_bytes or is_binary_bytes(raw_bytes):
                scan_cache[cache_key] = []
            else:
                scanned_oid_paths.add(cache_key)
                text = raw_bytes.decode("utf-8", errors="replace")
                scan_cache[cache_key] = scan_text_lines(
                    file_path,
                    text,
                    include_low_confidence=include_low_confidence,
                    settings=settings,
                )

        for match in scan_cache[cache_key]:
            key = (match.fingerprint, file_path)
            existing = live_matches.get(key)
            if existing is None:
                live_matches[key] = _LiveMatchInfo(match=match, branches=[ref])
            elif ref not in existing.branches:
                existing.branches.append(ref)

    return live_matches, len(scanned_oid_paths)


def _scan_hunk_lines(
    file_path: str,
    numbered_lines: list[tuple[int, str]],
    *,
    include_low_confidence: bool,
    settings: Settings,
) -> list[DetectionMatch]:
    """Run scan_text_lines on extracted diff lines and remap line numbers back to the source file."""
    if not numbered_lines or should_skip_path(file_path, settings):
        return []

    raw_text = "\n".join(text for _, text in numbered_lines)
    raw_bytes = raw_text.encode("utf-8", errors="ignore")
    if len(raw_bytes) > settings.max_blob_bytes or is_binary_bytes(raw_bytes):
        return []

    if file_path.endswith(".py"):
        raw_text = textwrap.dedent(raw_text)

    matches = scan_text_lines(
        file_path,
        raw_text,
        include_low_confidence=include_low_confidence,
        settings=settings,
    )
    remapped: list[DetectionMatch] = []
    for match in matches:
        idx = match.line_number - 1
        real_line = numbered_lines[idx][0] if 0 <= idx < len(numbered_lines) else match.line_number
        remapped.append(dataclasses.replace(match, line_number=real_line))
    return remapped


def _flush_hunk(
    hunk: _HunkState | None,
    commit: _CommitMeta,
    history_records: dict[tuple[str, str], _HistoryRecord],
    introduced_fps: set[tuple[str, str]],
    removed_fps: set[tuple[str, str]],
    *,
    include_low_confidence: bool,
    settings: Settings,
) -> None:
    """Analyze accumulated +/- lines of a single diff hunk and update lifecycle records."""
    if hunk is None or hunk.is_binary or hunk.is_oversized:
        return

    if hunk.added_lines and hunk.new_path != "/dev/null":
        for match in _scan_hunk_lines(
            hunk.new_path,
            hunk.added_lines,
            include_low_confidence=include_low_confidence,
            settings=settings,
        ):
            key = (match.fingerprint, hunk.new_path)
            introduced_fps.add(key)
            existing = history_records.get(key)
            if existing is None:
                history_records[key] = _HistoryRecord(
                    match=match,
                    introduced_commit=commit.sha,
                    introduced_at=commit.timestamp,
                    author_name=commit.author_name,
                    author_email=commit.author_email,
                    commit_message=commit.message,
                )
            else:
                existing.match = match
                if existing.introduced_commit is None or existing.removed_commit is not None:
                    existing.introduced_commit = commit.sha
                    existing.introduced_at = commit.timestamp
                    existing.removed_commit = None
                    existing.removed_at = None
                    existing.author_name = commit.author_name
                    existing.author_email = commit.author_email
                    existing.commit_message = commit.message

    if hunk.removed_lines and hunk.old_path != "/dev/null":
        for match in _scan_hunk_lines(
            hunk.old_path,
            hunk.removed_lines,
            include_low_confidence=include_low_confidence,
            settings=settings,
        ):
            key = (match.fingerprint, hunk.old_path)
            removed_fps.add(key)
            existing = history_records.get(key)
            if existing is None:
                history_records[key] = _HistoryRecord(
                    match=match,
                    removed_commit=commit.sha,
                    removed_at=commit.timestamp,
                    author_name=commit.author_name,
                    author_email=commit.author_email,
                    commit_message=commit.message,
                )
            else:
                existing.removed_commit = commit.sha
                existing.removed_at = commit.timestamp


async def _scan_commit_history(
    repo_path: Path,
    max_commits: int,
    settings: Settings,
    include_low_confidence: bool,
    files_scanned_base: int,
    cancel_event: asyncio.Event | None,
    on_progress: Callable[[ScanProgressEvent], Awaitable[None]] | None,
) -> tuple[dict[tuple[str, str], _HistoryRecord], list[dict[str, Any]], int, int]:
    """Step B: Stream `git log --all --reverse` diffs to track secret introductions & removals."""
    rc_cnt, out_cnt, _ = await _run_git_bytes(
        repo_path, ["rev-list", "--all", "--count"], cancel_event
    )
    raw_total = int(out_cnt.decode("utf-8", errors="ignore").strip() or "0") if rc_cnt == 0 else 0
    expected_commits = min(raw_total, max_commits) if max_commits > 0 else raw_total

    log_args = [
        "log",
        "--all",
        "--reverse",
        f"--format={_COMMIT_SENTINEL}{_FIELD_SEP}%H{_FIELD_SEP}%an{_FIELD_SEP}%ae{_FIELD_SEP}%aI{_FIELD_SEP}%s",
        "-p",
        "-U2",
        "--no-color",
    ]
    if max_commits > 0:
        log_args.insert(3, f"-n{max_commits}")

    if _is_cancelled(cancel_event):
        raise asyncio.CancelledError

    proc = await asyncio.create_subprocess_exec(
        "git",
        "-c",
        "core.quotePath=false",
        *log_args,
        cwd=repo_path,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        limit=8 * 1024 * 1024,
        env=_git_env(),
    )
    watcher = asyncio.create_task(_watch_cancel(proc, cancel_event))

    history_records: dict[tuple[str, str], _HistoryRecord] = {}
    timeline: list[dict[str, Any]] = []
    commits_scanned = 0
    current_commit: _CommitMeta | None = None
    current_hunk: _HunkState | None = None
    old_path = ""
    new_path = ""
    in_hunk = False
    skip_current_file = False
    hunk_bytes = 0
    introduced_fps: set[tuple[str, str]] = set()
    removed_fps: set[tuple[str, str]] = set()

    def finalize_commit() -> None:
        nonlocal current_hunk, current_commit, introduced_fps, removed_fps
        if current_commit is None:
            return
        _flush_hunk(
            current_hunk,
            current_commit,
            history_records,
            introduced_fps,
            removed_fps,
            include_low_confidence=include_low_confidence,
            settings=settings,
        )
        timeline.append(
            {
                "commit_sha": current_commit.sha,
                "short_sha": current_commit.sha[:7],
                "timestamp": current_commit.timestamp,
                "author": current_commit.author_name,
                "message": current_commit.message,
                "introduced": len(introduced_fps),
                "removed": len(removed_fps),
            }
        )
        current_hunk = None
        introduced_fps = set()
        removed_fps = set()

    try:
        assert proc.stdout is not None
        while True:
            if _is_cancelled(cancel_event):
                raise asyncio.CancelledError
            try:
                raw_line = await proc.stdout.readline()
            except ValueError:
                # Overlong single line (e.g. giant minified line): drain chunk safely and skip
                await proc.stdout.read(1024 * 1024)
                continue

            if not raw_line:
                break

            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")

            if line.startswith(_COMMIT_SENTINEL):
                finalize_commit()
                parts = line.split(_FIELD_SEP, 5)
                if len(parts) >= 6:
                    current_commit = _CommitMeta(
                        sha=parts[1],
                        author_name=parts[2],
                        author_email=parts[3],
                        timestamp=parts[4],
                        message=parts[5],
                    )
                    commits_scanned += 1
                    in_hunk = False
                    if commits_scanned == 1 or commits_scanned % 10 == 0:
                        await _emit(
                            on_progress,
                            ScanProgressEvent(
                                stage="scanning_history",
                                message=f"Auditing commit history ({commits_scanned}/{expected_commits or commits_scanned})",
                                commits_scanned=commits_scanned,
                                total_commits=expected_commits or commits_scanned,
                                files_scanned=files_scanned_base,
                                findings_count=len(history_records),
                            ),
                        )
                continue

            if current_commit is None:
                continue

            diff_match = _DIFF_HEADER_RE.match(line)
            if diff_match:
                _flush_hunk(
                    current_hunk,
                    current_commit,
                    history_records,
                    introduced_fps,
                    removed_fps,
                    include_low_confidence=include_low_confidence,
                    settings=settings,
                )
                current_hunk = None
                old_path = diff_match.group(1)
                new_path = diff_match.group(2)
                skip_current_file = should_skip_path(old_path, settings) and should_skip_path(
                    new_path, settings
                )
                hunk_bytes = 0
                in_hunk = False
                continue

            if line.startswith("--- "):
                candidate = line[4:].strip()
                old_path = "/dev/null" if candidate == "/dev/null" else candidate.removeprefix("a/")
                skip_current_file = (
                    (old_path == "/dev/null" or should_skip_path(old_path, settings))
                    and (new_path == "/dev/null" or should_skip_path(new_path, settings))
                )
                continue

            if line.startswith("+++ "):
                candidate = line[4:].strip()
                new_path = "/dev/null" if candidate == "/dev/null" else candidate.removeprefix("b/")
                skip_current_file = (
                    (old_path == "/dev/null" or should_skip_path(old_path, settings))
                    and (new_path == "/dev/null" or should_skip_path(new_path, settings))
                )
                continue

            if line.startswith("Binary files ") or line == "GIT binary patch":
                if current_hunk is not None:
                    current_hunk.is_binary = True
                in_hunk = False
                continue

            hunk_match = _HUNK_RE.match(line)
            if hunk_match:
                _flush_hunk(
                    current_hunk,
                    current_commit,
                    history_records,
                    introduced_fps,
                    removed_fps,
                    include_low_confidence=include_low_confidence,
                    settings=settings,
                )
                if skip_current_file:
                    current_hunk = None
                    in_hunk = False
                    continue
                current_hunk = _HunkState(
                    old_path=old_path,
                    new_path=new_path,
                    old_line=int(hunk_match.group(1)),
                    new_line=int(hunk_match.group(2)),
                )
                hunk_bytes = 0
                in_hunk = True
                continue

            if not in_hunk or current_hunk is None or skip_current_file:
                continue

            if line.startswith("+"):
                content = line[1:]
                hunk_bytes += len(content.encode("utf-8", errors="ignore"))
                if hunk_bytes > settings.max_blob_bytes:
                    current_hunk.is_oversized = True
                elif not current_hunk.is_oversized:
                    current_hunk.added_lines.append((current_hunk.new_line, content))
                current_hunk.new_line += 1
            elif line.startswith("-"):
                content = line[1:]
                hunk_bytes += len(content.encode("utf-8", errors="ignore"))
                if hunk_bytes > settings.max_blob_bytes:
                    current_hunk.is_oversized = True
                elif not current_hunk.is_oversized:
                    current_hunk.removed_lines.append((current_hunk.old_line, content))
                current_hunk.old_line += 1
            elif line.startswith(" "):
                current_hunk.old_line += 1
                current_hunk.new_line += 1

        finalize_commit()
        await proc.wait()
        if _is_cancelled(cancel_event):
            raise asyncio.CancelledError
    except asyncio.CancelledError:
        await _terminate_proc(proc)
        raise
    finally:
        watcher.cancel()
        try:
            await watcher
        except asyncio.CancelledError:
            pass

    return history_records, timeline, commits_scanned, expected_commits or commits_scanned


def _parse_diff_added_lines(diff_text: str) -> dict[str, set[int]]:
    """Extract {file_path: {added_line_numbers}} from `git diff HEAD` unified output."""
    added_by_file: dict[str, set[int]] = defaultdict(set)
    new_path = ""
    new_line = 0
    in_hunk = False

    for line in diff_text.splitlines():
        diff_match = _DIFF_HEADER_RE.match(line)
        if diff_match:
            new_path = diff_match.group(2)
            in_hunk = False
            continue
        if line.startswith("+++ "):
            candidate = line[4:].strip()
            new_path = "/dev/null" if candidate == "/dev/null" else candidate.removeprefix("b/")
            continue
        if line.startswith("Binary files ") or line == "GIT binary patch":
            in_hunk = False
            continue
        hunk_match = _HUNK_RE.match(line)
        if hunk_match:
            new_line = int(hunk_match.group(2))
            in_hunk = True
            continue
        if not in_hunk or not new_path or new_path == "/dev/null":
            continue
        if line.startswith("+"):
            added_by_file[new_path].add(new_line)
            new_line += 1
        elif line.startswith(" "):
            new_line += 1

    return added_by_file


def _scan_local_file(
    root: Path,
    rel_path: str,
    settings: Settings,
    include_low_confidence: bool,
) -> tuple[bool, list[DetectionMatch]]:
    """Read and scan a single file on disk if it passes path, size, and binary filters."""
    if should_skip_path(rel_path, settings):
        return False, []
    full_path = root / rel_path
    if not full_path.is_file() or full_path.is_symlink():
        return False, []
    try:
        size = full_path.stat().st_size
        if size <= 0 or size > settings.max_blob_bytes:
            return False, []
        raw_bytes = full_path.read_bytes()
    except OSError:
        return False, []

    if is_binary_bytes(raw_bytes):
        return False, []
    text = raw_bytes.decode("utf-8", errors="replace")
    return True, scan_text_lines(
        rel_path,
        text,
        include_low_confidence=include_low_confidence,
        settings=settings,
    )


async def _scan_git_working_tree(
    repo_path: Path,
    has_head: bool,
    settings: Settings,
    include_low_confidence: bool,
    cancel_event: asyncio.Event | None,
) -> tuple[list[ScanFindingRecord], int]:
    """Step C: Scan modified tracked files (`git diff HEAD`) and untracked/staged files."""
    findings: list[ScanFindingRecord] = []
    scanned_paths: set[str] = set()

    if has_head:
        rc_diff, out_diff, _ = await _run_git_bytes(
            repo_path, ["diff", "HEAD", "--unified=2", "--no-color"], cancel_event
        )
        if rc_diff == 0 and out_diff:
            added_by_file = _parse_diff_added_lines(out_diff.decode("utf-8", errors="replace"))
            for rel_path, added_lines in added_by_file.items():
                if _is_cancelled(cancel_event):
                    raise asyncio.CancelledError
                scanned, matches = _scan_local_file(
                    repo_path, rel_path, settings, include_low_confidence
                )
                if scanned:
                    scanned_paths.add(rel_path)
                for match in matches:
                    if match.line_number in added_lines:
                        findings.append(_record_from_match(match, status="WORKING_TREE"))

    list_args = ["ls-files", "--others", "--exclude-standard", "-z"]
    rc_untracked, out_untracked, _ = await _run_git_bytes(repo_path, list_args, cancel_event)
    candidate_paths: list[str] = []
    if rc_untracked == 0:
        for raw_p in out_untracked.split(b"\x00"):
            if raw_p:
                candidate_paths.append(raw_p.decode("utf-8", errors="replace"))

    if not has_head:
        rc_staged, out_staged, _ = await _run_git_bytes(
            repo_path, ["ls-files", "-z"], cancel_event
        )
        if rc_staged == 0:
            for raw_p in out_staged.split(b"\x00"):
                if raw_p:
                    rel = raw_p.decode("utf-8", errors="replace")
                    if rel not in candidate_paths:
                        candidate_paths.append(rel)

    for rel_path in candidate_paths:
        if _is_cancelled(cancel_event):
            raise asyncio.CancelledError
        if rel_path in scanned_paths:
            continue
        scanned, matches = _scan_local_file(
            repo_path, rel_path, settings, include_low_confidence
        )
        if scanned:
            scanned_paths.add(rel_path)
        for match in matches:
            findings.append(_record_from_match(match, status="WORKING_TREE"))

    return findings, len(scanned_paths)


async def _lookup_last_commit_for_path(
    repo_path: Path,
    ref: str,
    file_path: str,
    cancel_event: asyncio.Event | None,
) -> _CommitMeta | None:
    """Resolve the latest commit touching file_path when it predates the max_commits window."""
    rc, stdout, _ = await _run_git_bytes(
        repo_path,
        [
            "log",
            "-n1",
            f"--format=%H{_FIELD_SEP}%an{_FIELD_SEP}%ae{_FIELD_SEP}%aI{_FIELD_SEP}%s",
            ref,
            "--",
            file_path,
        ],
        cancel_event,
    )
    if rc != 0 or not stdout:
        return None
    parts = stdout.decode("utf-8", errors="replace").strip().split(_FIELD_SEP, 4)
    if len(parts) < 5:
        return None
    return _CommitMeta(
        sha=parts[0],
        author_name=parts[1],
        author_email=parts[2],
        timestamp=parts[3],
        message=parts[4],
    )


def _build_provider_breakdown(findings: list[ScanFindingRecord]) -> list[dict[str, Any]]:
    """Aggregate findings by provider and status for dashboard breakdown bars."""
    buckets: dict[str, dict[str, Any]] = {}
    for finding in findings:
        entry = buckets.get(finding.provider)
        if entry is None:
            entry = {
                "provider": finding.provider,
                "category": finding.category,
                "count": 0,
                "active": 0,
                "zombie": 0,
                "working_tree": 0,
                "highest_severity": finding.severity,
            }
            buckets[finding.provider] = entry

        entry["count"] += 1
        if finding.status == "ACTIVE":
            entry["active"] += 1
        elif finding.status == "ZOMBIE":
            entry["zombie"] += 1
        elif finding.status == "WORKING_TREE":
            entry["working_tree"] += 1

        if _SEVERITY_ORDER.get(finding.severity, 99) < _SEVERITY_ORDER.get(
            entry["highest_severity"], 99
        ):
            entry["highest_severity"] = finding.severity

    return sorted(
        buckets.values(),
        key=lambda item: (-item["count"], item["provider"]),
    )


def _sort_findings(findings: list[ScanFindingRecord]) -> list[ScanFindingRecord]:
    """Sort findings deterministically by status, severity, file path, and line number."""
    return sorted(
        findings,
        key=lambda f: (
            _STATUS_ORDER.get(f.status, 99),
            _SEVERITY_ORDER.get(f.severity, 99),
            f.file_path,
            f.line_number,
        ),
    )


async def _scan_plain_directory(
    repo_path: Path,
    repository_label: str,
    settings: Settings,
    include_low_confidence: bool,
    cancel_event: asyncio.Event | None,
    on_progress: Callable[[ScanProgressEvent], Awaitable[None]] | None,
) -> ScanResult:
    """Fallback directory scan for folders without `.git`, emitting WORKING_TREE findings."""
    findings: list[ScanFindingRecord] = []
    files_scanned = 0

    await _emit(
        on_progress,
        ScanProgressEvent(
            stage="scanning_working_tree",
            message=f"Scanning directory files in {repository_label}",
        ),
    )

    for root_str, dirnames, filenames in os.walk(repo_path):
        if _is_cancelled(cancel_event):
            await _emit(
                on_progress,
                ScanProgressEvent(stage="cancelled", message="Scan cancelled", files_scanned=files_scanned),
            )
            return ScanResult(
                repository_label=repository_label,
                repo_path=str(repo_path),
                repo_type="directory",
                files_scanned=files_scanned,
                findings=_sort_findings(findings),
                provider_breakdown=_build_provider_breakdown(findings),
                cancelled=True,
            )

        dirnames[:] = sorted(d for d in dirnames if d not in settings.ignored_dirs)
        root_path = Path(root_str)
        for fname in sorted(filenames):
            if _is_cancelled(cancel_event):
                await _emit(
                    on_progress,
                    ScanProgressEvent(stage="cancelled", message="Scan cancelled", files_scanned=files_scanned),
                )
                return ScanResult(
                    repository_label=repository_label,
                    repo_path=str(repo_path),
                    repo_type="directory",
                    files_scanned=files_scanned,
                    findings=_sort_findings(findings),
                    provider_breakdown=_build_provider_breakdown(findings),
                    cancelled=True,
                )

            rel_path = (root_path / fname).relative_to(repo_path).as_posix()
            scanned, matches = _scan_local_file(
                repo_path, rel_path, settings, include_low_confidence
            )
            if scanned:
                files_scanned += 1
            for match in matches:
                record = _record_from_match(match, status="WORKING_TREE")
                findings.append(record)
                await _emit(
                    on_progress,
                    ScanProgressEvent(
                        stage="scanning_working_tree",
                        message=f"Found {record.provider} candidate in {record.file_path}",
                        files_scanned=files_scanned,
                        findings_count=len(findings),
                        finding_preview=_finding_preview(record),
                    ),
                )
            await asyncio.sleep(0)

    sorted_findings = _sort_findings(findings)
    await _emit(
        on_progress,
        ScanProgressEvent(
            stage="completed",
            message=f"Directory scan complete ({len(sorted_findings)} findings)",
            files_scanned=files_scanned,
            findings_count=len(sorted_findings),
        ),
    )
    return ScanResult(
        repository_label=repository_label,
        repo_path=str(repo_path),
        repo_type="directory",
        files_scanned=files_scanned,
        findings=sorted_findings,
        provider_breakdown=_build_provider_breakdown(sorted_findings),
        cancelled=False,
    )


async def scan_repository(
    repo_path: Path,
    max_commits: int = 500,
    include_low_confidence: bool = False,
    scan_working_tree: bool = True,
    repository_label: str = "",
    cancel_event: asyncio.Event | None = None,
    on_progress: Callable[[ScanProgressEvent], Awaitable[None]] | None = None,
) -> ScanResult:
    """Audit a git repository (HEAD-first, commit history, working tree) or plain directory."""
    target_path = Path(repo_path).resolve()
    if not target_path.exists():
        raise FileNotFoundError(f"Repository path does not exist: {target_path}")
    if not target_path.is_dir():
        raise NotADirectoryError(f"Repository path is not a directory: {target_path}")

    settings = get_settings()
    label = repository_label or target_path.name

    if _is_cancelled(cancel_event):
        await _emit(on_progress, ScanProgressEvent(stage="cancelled", message="Scan cancelled"))
        return ScanResult(
            repository_label=label,
            repo_path=str(target_path),
            repo_type="git" if _is_git_repository(target_path) else "directory",
            cancelled=True,
        )

    if not _is_git_repository(target_path):
        return await _scan_plain_directory(
            target_path,
            label,
            settings,
            include_low_confidence,
            cancel_event,
            on_progress,
        )

    is_bare = False
    default_branch: str | None = None
    commits_scanned = 0
    total_commits = 0
    files_scanned = 0
    timeline: list[dict[str, Any]] = []

    try:
        await _emit(
            on_progress,
            ScanProgressEvent(stage="initializing", message=f"Inspecting git repository {label}"),
        )
        is_bare, has_head, head_branch = await _detect_bare_and_head(target_path, cancel_event)
        default_branch = head_branch

        live_matches: dict[tuple[str, str], _LiveMatchInfo] = {}
        history_records: dict[tuple[str, str], _HistoryRecord] = {}
        working_findings: list[ScanFindingRecord] = []

        if has_head:
            await _emit(
                on_progress,
                ScanProgressEvent(
                    stage="scanning_head",
                    message="Scanning HEAD and live branch snapshots",
                ),
            )
            live_matches, head_files = await _scan_live_branches(
                target_path,
                head_branch,
                settings,
                include_low_confidence,
                cancel_event,
            )
            files_scanned += head_files

            history_records, timeline, commits_scanned, total_commits = await _scan_commit_history(
                target_path,
                max_commits,
                settings,
                include_low_confidence,
                files_scanned,
                cancel_event,
                on_progress,
            )

        if scan_working_tree and not is_bare:
            await _emit(
                on_progress,
                ScanProgressEvent(
                    stage="scanning_working_tree",
                    message="Scanning uncommitted working tree changes",
                    commits_scanned=commits_scanned,
                    total_commits=total_commits,
                    files_scanned=files_scanned,
                ),
            )
            working_findings, wt_files = await _scan_git_working_tree(
                target_path,
                has_head,
                settings,
                include_low_confidence,
                cancel_event,
            )
            files_scanned += wt_files

        await _emit(
            on_progress,
            ScanProgressEvent(
                stage="reconciling",
                message="Correlating ACTIVE vs. ZOMBIE secret lifecycles",
                commits_scanned=commits_scanned,
                total_commits=total_commits,
                files_scanned=files_scanned,
            ),
        )

        reconciled: list[ScanFindingRecord] = []
        for (fingerprint, file_path), live_info in live_matches.items():
            if _is_cancelled(cancel_event):
                raise asyncio.CancelledError
            hist = history_records.get((fingerprint, file_path))
            primary_branch = live_info.branches[0] if live_info.branches else head_branch
            if hist is not None:
                record = _record_from_match(
                    live_info.match,
                    status="ACTIVE",
                    branch=primary_branch,
                    branches=tuple(live_info.branches),
                    commit_sha=hist.introduced_commit,
                    introduced_commit=hist.introduced_commit,
                    introduced_at=hist.introduced_at,
                    author_name=hist.author_name,
                    author_email=hist.author_email,
                    commit_message=hist.commit_message,
                )
            else:
                fallback_meta = await _lookup_last_commit_for_path(
                    target_path,
                    primary_branch or "HEAD",
                    file_path,
                    cancel_event,
                )
                record = _record_from_match(
                    live_info.match,
                    status="ACTIVE",
                    branch=primary_branch,
                    branches=tuple(live_info.branches),
                    commit_sha=fallback_meta.sha if fallback_meta else None,
                    introduced_commit=fallback_meta.sha if fallback_meta else None,
                    introduced_at=fallback_meta.timestamp if fallback_meta else None,
                    author_name=fallback_meta.author_name if fallback_meta else None,
                    author_email=fallback_meta.author_email if fallback_meta else None,
                    commit_message=fallback_meta.message if fallback_meta else None,
                )
            reconciled.append(record)

        for (fingerprint, file_path), hist in history_records.items():
            if (fingerprint, file_path) in live_matches:
                continue
            reconciled.append(
                _record_from_match(
                    hist.match,
                    status="ZOMBIE",
                    branch=None,
                    branches=(),
                    commit_sha=hist.removed_commit or hist.introduced_commit,
                    introduced_commit=hist.introduced_commit,
                    introduced_at=hist.introduced_at,
                    removed_commit=hist.removed_commit,
                    removed_at=hist.removed_at,
                    author_name=hist.author_name,
                    author_email=hist.author_email,
                    commit_message=hist.commit_message,
                )
            )

        reconciled.extend(working_findings)
        sorted_findings = _sort_findings(reconciled)

        for record in sorted_findings:
            await _emit(
                on_progress,
                ScanProgressEvent(
                    stage="reconciling",
                    message=f"Classified {record.status} {record.provider} finding in {record.file_path}",
                    commits_scanned=commits_scanned,
                    total_commits=total_commits,
                    files_scanned=files_scanned,
                    findings_count=len(sorted_findings),
                    finding_preview=_finding_preview(record),
                ),
            )

        await _emit(
            on_progress,
            ScanProgressEvent(
                stage="completed",
                message=f"Audit complete ({len(sorted_findings)} findings across {commits_scanned} commits)",
                commits_scanned=commits_scanned,
                total_commits=total_commits,
                files_scanned=files_scanned,
                findings_count=len(sorted_findings),
            ),
        )

        return ScanResult(
            repository_label=label,
            repo_path=str(target_path),
            repo_type="git",
            is_bare=is_bare,
            default_branch=default_branch,
            commits_scanned=commits_scanned,
            total_commits=total_commits,
            files_scanned=files_scanned,
            findings=sorted_findings,
            timeline=timeline,
            provider_breakdown=_build_provider_breakdown(sorted_findings),
            cancelled=False,
        )
    except asyncio.CancelledError:
        await _emit(
            on_progress,
            ScanProgressEvent(
                stage="cancelled",
                message="Scan cancelled",
                commits_scanned=commits_scanned,
                total_commits=total_commits,
                files_scanned=files_scanned,
            ),
        )
        return ScanResult(
            repository_label=label,
            repo_path=str(target_path),
            repo_type="git",
            is_bare=is_bare,
            default_branch=default_branch,
            commits_scanned=commits_scanned,
            total_commits=total_commits,
            files_scanned=files_scanned,
            timeline=timeline,
            cancelled=True,
        )
