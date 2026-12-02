"""SQLite persistence layer for LeakWatch scans, findings, and fingerprint suppressions."""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.engine.git_scanner import ScanFindingRecord, ScanResult

VALID_TRIAGE_STATES: frozenset[str] = frozenset(
    {"OPEN", "FALSE_POSITIVE", "RESOLVED", "ACKNOWLEDGED"}
)
SUPPRESSIBLE_TRIAGE_STATES: frozenset[str] = frozenset({"FALSE_POSITIVE", "RESOLVED"})
VALID_SCAN_STATUSES: frozenset[str] = frozenset(
    {"PENDING", "RUNNING", "COMPLETED", "FAILED", "CANCELLED"}
)


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _escape_like(term: str) -> str:
    """Escape SQLite LIKE wildcards so user queries match literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _json_loads_list(raw: str | None) -> list[Any]:
    """Safely deserialize a JSON array column."""
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []


class Database:
    """Thread-safe per-operation SQLite store with WAL mode and fingerprint suppressions."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path) if str(db_path) != ":memory:" else db_path
        if isinstance(self.db_path, Path):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """Open a WAL-enabled SQLite connection and commit/rollback cleanly."""
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Create tables and indexes if they do not already exist."""
        with self._connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,
                    source_target TEXT NOT NULL,
                    repository_label TEXT NOT NULL,
                    repo_type TEXT NOT NULL DEFAULT 'git',
                    is_bare INTEGER NOT NULL DEFAULT 0,
                    default_branch TEXT,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    commits_scanned INTEGER NOT NULL DEFAULT 0,
                    total_commits INTEGER NOT NULL DEFAULT 0,
                    files_scanned INTEGER NOT NULL DEFAULT 0,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    active_count INTEGER NOT NULL DEFAULT 0,
                    zombie_count INTEGER NOT NULL DEFAULT 0,
                    working_tree_count INTEGER NOT NULL DEFAULT 0,
                    high_confidence_count INTEGER NOT NULL DEFAULT 0,
                    timeline_json TEXT NOT NULL DEFAULT '[]',
                    provider_breakdown_json TEXT NOT NULL DEFAULT '[]',
                    error_message TEXT,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    blast_radius TEXT NOT NULL,
                    remediation_steps_json TEXT NOT NULL DEFAULT '[]',
                    docs_url TEXT NOT NULL DEFAULT '',
                    file_path TEXT NOT NULL,
                    line_number INTEGER NOT NULL,
                    masked_secret TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    entropy REAL NOT NULL,
                    confidence TEXT NOT NULL,
                    confidence_reason TEXT NOT NULL,
                    snippet TEXT NOT NULL,
                    line_text TEXT NOT NULL,
                    status TEXT NOT NULL,
                    branch TEXT,
                    branches_json TEXT NOT NULL DEFAULT '[]',
                    commit_sha TEXT,
                    introduced_commit TEXT,
                    introduced_at TEXT,
                    removed_commit TEXT,
                    removed_at TEXT,
                    author_name TEXT,
                    author_email TEXT,
                    commit_message TEXT,
                    triage_state TEXT NOT NULL DEFAULT 'OPEN',
                    triage_reason TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS suppressions (
                    fingerprint TEXT PRIMARY KEY,
                    triage_state TEXT NOT NULL,
                    reason TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scans_created_at
                    ON scans(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_scan_id
                    ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_fingerprint
                    ON findings(fingerprint);
                CREATE INDEX IF NOT EXISTS idx_findings_status
                    ON findings(status);
                CREATE INDEX IF NOT EXISTS idx_findings_severity
                    ON findings(severity);
                CREATE INDEX IF NOT EXISTS idx_findings_confidence
                    ON findings(confidence);
                """
            )

    @staticmethod
    def _row_to_scan(row: sqlite3.Row) -> dict[str, Any]:
        """Convert a SQLite scan row to a JSON-friendly dictionary."""
        return {
            "id": row["id"],
            "source_type": row["source_type"],
            "source_target": row["source_target"],
            "repository_label": row["repository_label"],
            "repo_type": row["repo_type"],
            "is_bare": bool(row["is_bare"]),
            "default_branch": row["default_branch"],
            "status": row["status"],
            "commits_scanned": row["commits_scanned"],
            "total_commits": row["total_commits"],
            "files_scanned": row["files_scanned"],
            "findings_count": row["findings_count"],
            "active_count": row["active_count"],
            "zombie_count": row["zombie_count"],
            "working_tree_count": row["working_tree_count"],
            "high_confidence_count": row["high_confidence_count"],
            "timeline": _json_loads_list(row["timeline_json"]),
            "provider_breakdown": _json_loads_list(row["provider_breakdown_json"]),
            "error_message": row["error_message"],
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "completed_at": row["completed_at"],
        }

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
        """Convert a SQLite finding row to a JSON-friendly dictionary."""
        return {
            "id": row["id"],
            "scan_id": row["scan_id"],
            "rule_id": row["rule_id"],
            "rule_name": row["rule_name"],
            "category": row["category"],
            "provider": row["provider"],
            "severity": row["severity"],
            "blast_radius": row["blast_radius"],
            "remediation_steps": _json_loads_list(row["remediation_steps_json"]),
            "docs_url": row["docs_url"],
            "file_path": row["file_path"],
            "line_number": row["line_number"],
            "masked_secret": row["masked_secret"],
            "fingerprint": row["fingerprint"],
            "entropy": row["entropy"],
            "confidence": row["confidence"],
            "confidence_reason": row["confidence_reason"],
            "snippet": row["snippet"],
            "line_text": row["line_text"],
            "status": row["status"],
            "branch": row["branch"],
            "branches": _json_loads_list(row["branches_json"]),
            "commit_sha": row["commit_sha"],
            "introduced_commit": row["introduced_commit"],
            "introduced_at": row["introduced_at"],
            "removed_commit": row["removed_commit"],
            "removed_at": row["removed_at"],
            "author_name": row["author_name"],
            "author_email": row["author_email"],
            "commit_message": row["commit_message"],
            "triage_state": row["triage_state"],
            "triage_reason": row["triage_reason"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_suppression(row: sqlite3.Row) -> dict[str, Any]:
        """Convert a SQLite suppression row to a dictionary."""
        return {
            "fingerprint": row["fingerprint"],
            "triage_state": row["triage_state"],
            "reason": row["reason"],
            "updated_at": row["updated_at"],
        }

    def create_scan(
        self,
        *,
        scan_id: str | None = None,
        source_type: str = "local",
        source_target: str = "",
        repository_label: str = "",
        repo_type: str = "git",
        is_bare: bool = False,
        default_branch: str | None = None,
        status: str = "PENDING",
        total_commits: int = 0,
    ) -> dict[str, Any]:
        """Insert a new scan metadata record and return it."""
        if status not in VALID_SCAN_STATUSES:
            raise ValueError(f"Unsupported scan status: {status}")

        resolved_id = scan_id or uuid.uuid4().hex
        now = _utc_now_iso()
        started_at = now if status == "RUNNING" else None
        label = repository_label or Path(source_target).name or resolved_id

        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, source_type, source_target, repository_label, repo_type,
                    is_bare, default_branch, status, total_commits, created_at, started_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    resolved_id,
                    source_type,
                    source_target,
                    label,
                    repo_type,
                    1 if is_bare else 0,
                    default_branch,
                    status,
                    total_commits,
                    now,
                    started_at,
                ),
            )
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ?",
                (resolved_id,),
            ).fetchone()
        assert row is not None
        return self._row_to_scan(row)

    def update_scan_completion(
        self,
        scan_id: str,
        *,
        scan_result: ScanResult | None = None,
        status: str | None = None,
        commits_scanned: int | None = None,
        total_commits: int | None = None,
        files_scanned: int | None = None,
        findings_count: int | None = None,
        active_count: int | None = None,
        zombie_count: int | None = None,
        working_tree_count: int | None = None,
        high_confidence_count: int | None = None,
        repo_type: str | None = None,
        is_bare: bool | None = None,
        default_branch: str | None = None,
        repository_label: str | None = None,
        timeline: list[dict[str, Any]] | None = None,
        provider_breakdown: list[dict[str, Any]] | None = None,
        error_message: str | None = None,
        completed_at: str | None = None,
    ) -> dict[str, Any] | None:
        """Update scan completion status, metrics, timeline, and provider breakdown."""
        if scan_result is not None:
            if status is None:
                status = "CANCELLED" if scan_result.cancelled else "COMPLETED"
            if repository_label is None:
                repository_label = scan_result.repository_label
            if repo_type is None:
                repo_type = scan_result.repo_type
            if is_bare is None:
                is_bare = scan_result.is_bare
            if default_branch is None:
                default_branch = scan_result.default_branch
            if commits_scanned is None:
                commits_scanned = scan_result.commits_scanned
            if total_commits is None:
                total_commits = scan_result.total_commits
            if files_scanned is None:
                files_scanned = scan_result.files_scanned
            if timeline is None:
                timeline = scan_result.timeline
            if provider_breakdown is None:
                provider_breakdown = scan_result.provider_breakdown
            if findings_count is None:
                findings_count = len(scan_result.findings)
            if active_count is None:
                active_count = sum(1 for f in scan_result.findings if f.status == "ACTIVE")
            if zombie_count is None:
                zombie_count = sum(1 for f in scan_result.findings if f.status == "ZOMBIE")
            if working_tree_count is None:
                working_tree_count = sum(
                    1 for f in scan_result.findings if f.status == "WORKING_TREE"
                )
            if high_confidence_count is None:
                high_confidence_count = sum(
                    1 for f in scan_result.findings if f.confidence == "HIGH"
                )

        if status is None:
            status = "COMPLETED"
        if status not in VALID_SCAN_STATUSES:
            raise ValueError(f"Unsupported scan status: {status}")

        resolved_completed_at = completed_at
        if resolved_completed_at is None and status in {"COMPLETED", "FAILED", "CANCELLED"}:
            resolved_completed_at = _utc_now_iso()

        updates: list[str] = ["status = ?"]
        params: list[Any] = [status]

        if status == "RUNNING":
            updates.append("started_at = COALESCE(started_at, ?)")
            params.append(_utc_now_iso())

        field_map: list[tuple[str, Any]] = [
            ("repository_label", repository_label),
            ("repo_type", repo_type),
            ("is_bare", (1 if is_bare else 0) if is_bare is not None else None),
            ("default_branch", default_branch),
            ("commits_scanned", commits_scanned),
            ("total_commits", total_commits),
            ("files_scanned", files_scanned),
            ("findings_count", findings_count),
            ("active_count", active_count),
            ("zombie_count", zombie_count),
            ("working_tree_count", working_tree_count),
            ("high_confidence_count", high_confidence_count),
            ("timeline_json", json.dumps(timeline) if timeline is not None else None),
            (
                "provider_breakdown_json",
                json.dumps(provider_breakdown) if provider_breakdown is not None else None,
            ),
            ("error_message", error_message),
            ("completed_at", resolved_completed_at),
        ]
        for column, value in field_map:
            if value is not None:
                updates.append(f"{column} = ?")
                params.append(value)

        params.append(scan_id)

        with self._connection() as conn:
            cursor = conn.execute(
                f"UPDATE scans SET {', '.join(updates)} WHERE id = ?",
                params,
            )
            if cursor.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._row_to_scan(row) if row is not None else None

    @staticmethod
    def _normalize_finding_input(item: ScanFindingRecord | dict[str, Any]) -> dict[str, Any]:
        """Extract only secret-safe fields from a ScanFindingRecord or dictionary."""
        if isinstance(item, ScanFindingRecord):
            return {
                "rule_id": item.rule_id,
                "rule_name": item.rule_name,
                "category": item.category,
                "provider": item.provider,
                "severity": item.severity,
                "blast_radius": item.blast_radius,
                "remediation_steps": list(item.remediation_steps),
                "docs_url": item.docs_url,
                "file_path": item.file_path,
                "line_number": int(item.line_number),
                "masked_secret": item.masked_secret,
                "fingerprint": item.fingerprint,
                "entropy": float(item.entropy),
                "confidence": item.confidence,
                "confidence_reason": item.confidence_reason,
                "snippet": item.snippet,
                "line_text": item.line_text,
                "status": item.status,
                "branch": item.branch,
                "branches": list(item.branches),
                "commit_sha": item.commit_sha,
                "introduced_commit": item.introduced_commit,
                "introduced_at": item.introduced_at,
                "removed_commit": item.removed_commit,
                "removed_at": item.removed_at,
                "author_name": item.author_name,
                "author_email": item.author_email,
                "commit_message": item.commit_message,
                "triage_state": "OPEN",
                "triage_reason": None,
            }

        return {
            "rule_id": str(item["rule_id"]),
            "rule_name": str(item["rule_name"]),
            "category": str(item.get("category", "generic")),
            "provider": str(item.get("provider", "Generic")),
            "severity": str(item["severity"]),
            "blast_radius": str(item.get("blast_radius", "")),
            "remediation_steps": list(item.get("remediation_steps", ())),
            "docs_url": str(item.get("docs_url", "")),
            "file_path": str(item["file_path"]),
            "line_number": int(item["line_number"]),
            "masked_secret": str(item["masked_secret"]),
            "fingerprint": str(item["fingerprint"]),
            "entropy": float(item.get("entropy", 0.0)),
            "confidence": str(item.get("confidence", "MEDIUM")),
            "confidence_reason": str(item.get("confidence_reason", "")),
            "snippet": str(item.get("snippet", "")),
            "line_text": str(item.get("line_text", "")),
            "status": str(item.get("status", "ACTIVE")),
            "branch": item.get("branch"),
            "branches": list(item.get("branches", ())),
            "commit_sha": item.get("commit_sha"),
            "introduced_commit": item.get("introduced_commit"),
            "introduced_at": item.get("introduced_at"),
            "removed_commit": item.get("removed_commit"),
            "removed_at": item.get("removed_at"),
            "author_name": item.get("author_name"),
            "author_email": item.get("author_email"),
            "commit_message": item.get("commit_message"),
            "triage_state": str(item.get("triage_state", "OPEN")),
            "triage_reason": item.get("triage_reason"),
        }

    def insert_findings(
        self,
        scan_id: str,
        findings: Sequence[ScanFindingRecord | dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Persist redacted findings for a scan and apply persistent fingerprint suppressions."""
        if not findings:
            return []

        normalized = [self._normalize_finding_input(item) for item in findings]
        fingerprints = sorted({item["fingerprint"] for item in normalized})
        now = _utc_now_iso()

        with self._connection() as conn:
            suppression_map: dict[str, tuple[str, str | None]] = {}
            if fingerprints:
                placeholders = ", ".join("?" for _ in fingerprints)
                sup_rows = conn.execute(
                    f"SELECT fingerprint, triage_state, reason FROM suppressions WHERE fingerprint IN ({placeholders})",
                    fingerprints,
                ).fetchall()
                for sup in sup_rows:
                    suppression_map[sup["fingerprint"]] = (
                        sup["triage_state"],
                        sup["reason"],
                    )

            inserted_ids: list[int] = []
            for entry in normalized:
                triage_state = entry["triage_state"]
                triage_reason = entry["triage_reason"]
                sup = suppression_map.get(entry["fingerprint"])
                if sup is not None:
                    triage_state, sup_reason = sup
                    if triage_reason is None:
                        triage_reason = sup_reason

                if triage_state not in VALID_TRIAGE_STATES:
                    raise ValueError(f"Unsupported triage state: {triage_state}")

                cursor = conn.execute(
                    """
                    INSERT INTO findings (
                        scan_id, rule_id, rule_name, category, provider, severity,
                        blast_radius, remediation_steps_json, docs_url,
                        file_path, line_number, masked_secret, fingerprint, entropy,
                        confidence, confidence_reason, snippet, line_text, status,
                        branch, branches_json, commit_sha, introduced_commit,
                        introduced_at, removed_commit, removed_at, author_name,
                        author_email, commit_message, triage_state, triage_reason,
                        updated_at
                    )
                    VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    """,
                    (
                        scan_id,
                        entry["rule_id"],
                        entry["rule_name"],
                        entry["category"],
                        entry["provider"],
                        entry["severity"],
                        entry["blast_radius"],
                        json.dumps(entry["remediation_steps"]),
                        entry["docs_url"],
                        entry["file_path"],
                        entry["line_number"],
                        entry["masked_secret"],
                        entry["fingerprint"],
                        entry["entropy"],
                        entry["confidence"],
                        entry["confidence_reason"],
                        entry["snippet"],
                        entry["line_text"],
                        entry["status"],
                        entry["branch"],
                        json.dumps(entry["branches"]),
                        entry["commit_sha"],
                        entry["introduced_commit"],
                        entry["introduced_at"],
                        entry["removed_commit"],
                        entry["removed_at"],
                        entry["author_name"],
                        entry["author_email"],
                        entry["commit_message"],
                        triage_state,
                        triage_reason,
                        now,
                    ),
                )
                assert cursor.lastrowid is not None
                inserted_ids.append(int(cursor.lastrowid))

            conn.execute(
                """
                UPDATE scans SET
                    findings_count = (SELECT COUNT(*) FROM findings WHERE scan_id = ?),
                    active_count = (SELECT COUNT(*) FROM findings WHERE scan_id = ? AND status = 'ACTIVE'),
                    zombie_count = (SELECT COUNT(*) FROM findings WHERE scan_id = ? AND status = 'ZOMBIE'),
                    working_tree_count = (SELECT COUNT(*) FROM findings WHERE scan_id = ? AND status = 'WORKING_TREE'),
                    high_confidence_count = (SELECT COUNT(*) FROM findings WHERE scan_id = ? AND confidence = 'HIGH')
                WHERE id = ?
                """,
                (scan_id, scan_id, scan_id, scan_id, scan_id, scan_id),
            )

            id_placeholders = ", ".join("?" for _ in inserted_ids)
            rows = conn.execute(
                f"SELECT * FROM findings WHERE id IN ({id_placeholders}) ORDER BY id ASC",
                inserted_ids,
            ).fetchall()

        return [self._row_to_finding(row) for row in rows]

    def list_scans(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        """List scans ordered newest-first with pagination."""
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM scans
                ORDER BY created_at DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [self._row_to_scan(row) for row in rows]

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        """Fetch a single scan record by ID, or None if not found."""
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ?",
                (scan_id,),
            ).fetchone()
        return self._row_to_scan(row) if row is not None else None

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and cascade-delete its findings. Return True if deleted."""
        with self._connection() as conn:
            cursor = conn.execute(
                "DELETE FROM scans WHERE id = ?",
                (scan_id,),
            )
            return cursor.rowcount > 0

    def list_findings(
        self,
        scan_id: str,
        *,
        status: str | None = None,
        confidence: str | None = None,
        severity: str | None = None,
        provider: str | None = None,
        triage_state: str | None = None,
        q: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Query findings for a scan with optional filters and full-text substring matching."""
        clauses: list[str] = ["scan_id = ?"]
        params: list[Any] = [scan_id]

        if status:
            clauses.append("status = ?")
            params.append(status)
        if confidence:
            clauses.append("confidence = ?")
            params.append(confidence)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if provider:
            clauses.append("provider = ?")
            params.append(provider)
        if triage_state:
            clauses.append("triage_state = ?")
            params.append(triage_state)
        if q and q.strip():
            like_pattern = f"%{_escape_like(q.strip().lower())}%"
            clauses.append(
                "("
                "LOWER(file_path) LIKE ? ESCAPE '\\' OR "
                "LOWER(rule_name) LIKE ? ESCAPE '\\' OR "
                "LOWER(provider) LIKE ? ESCAPE '\\' OR "
                "LOWER(masked_secret) LIKE ? ESCAPE '\\' OR "
                "LOWER(COALESCE(commit_message, '')) LIKE ? ESCAPE '\\' OR "
                "LOWER(COALESCE(author_name, '')) LIKE ? ESCAPE '\\'"
                ")"
            )
            params.extend([like_pattern] * 6)

        where_sql = " AND ".join(clauses)
        params.extend([limit, offset])

        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM findings
                WHERE {where_sql}
                ORDER BY
                    CASE status WHEN 'ACTIVE' THEN 0 WHEN 'WORKING_TREE' THEN 1 ELSE 2 END ASC,
                    CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END ASC,
                    file_path ASC,
                    line_number ASC,
                    id ASC
                LIMIT ? OFFSET ?
                """,
                params,
            ).fetchall()
        return [self._row_to_finding(row) for row in rows]

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        """Fetch a single finding by integer primary key."""
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
        return self._row_to_finding(row) if row is not None else None

    def update_finding_triage(
        self,
        finding_id: int,
        triage_state: str,
        *,
        persist_suppression: bool = False,
        reason: str | None = None,
    ) -> dict[str, Any] | None:
        """Update finding triage state and optionally persist a fingerprint suppression."""
        if triage_state not in VALID_TRIAGE_STATES:
            raise ValueError(f"Unsupported triage state: {triage_state}")

        now = _utc_now_iso()
        with self._connection() as conn:
            existing = conn.execute(
                "SELECT fingerprint FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
            if existing is None:
                return None

            conn.execute(
                """
                UPDATE findings
                SET triage_state = ?, triage_reason = ?, updated_at = ?
                WHERE id = ?
                """,
                (triage_state, reason, now, finding_id),
            )

            fingerprint = existing["fingerprint"]
            if persist_suppression:
                if triage_state in SUPPRESSIBLE_TRIAGE_STATES:
                    conn.execute(
                        """
                        INSERT INTO suppressions (fingerprint, triage_state, reason, updated_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(fingerprint) DO UPDATE SET
                            triage_state = excluded.triage_state,
                            reason = excluded.reason,
                            updated_at = excluded.updated_at
                        """,
                        (fingerprint, triage_state, reason, now),
                    )
                elif triage_state == "OPEN":
                    conn.execute(
                        "DELETE FROM suppressions WHERE fingerprint = ?",
                        (fingerprint,),
                    )

            updated_row = conn.execute(
                "SELECT * FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()

        return self._row_to_finding(updated_row) if updated_row is not None else None

    def list_suppressions(self) -> list[dict[str, Any]]:
        """Return all persisted fingerprint suppression entries."""
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM suppressions ORDER BY updated_at DESC, fingerprint ASC"
            ).fetchall()
        return [self._row_to_suppression(row) for row in rows]
