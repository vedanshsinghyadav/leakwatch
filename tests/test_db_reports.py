"""Tests for SQLite persistence, audit report exporters, and standalone pre-commit hook."""

from __future__ import annotations

import ast
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from backend.db import Database
from backend.engine.git_scanner import ScanFindingRecord, ScanResult
from backend.reports import (
    render_html_report,
    render_json_report,
    render_precommit_script,
    render_precommit_yaml,
)


def _sample_finding(
    *,
    rule_id: str = "aws-access-key-id",
    rule_name: str = "AWS Access Key ID",
    provider: str = "AWS",
    severity: str = "CRITICAL",
    status: str = "ACTIVE",
    confidence: str = "HIGH",
    file_path: str = "config/settings.py",
    line_number: int = 12,
    masked_secret: str = "AKIA************MPLE",
    fingerprint: str = "fp_aws_000111222333444",
    commit_message: str = "Add config loader",
    author_name: str = "Alice Dev",
) -> ScanFindingRecord:
    """Build a realistic redacted ScanFindingRecord for persistence and report tests."""
    return ScanFindingRecord(
        rule_id=rule_id,
        rule_name=rule_name,
        category="cloud_iam",
        provider=provider,
        severity=severity,
        blast_radius="Programmatic AWS IAM access.",
        remediation_steps=(
            "Deactivate the IAM access key.",
            "Audit CloudTrail logs.",
        ),
        docs_url="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
        file_path=file_path,
        line_number=line_number,
        masked_secret=masked_secret,
        fingerprint=fingerprint,
        entropy=3.85,
        confidence=confidence,
        confidence_reason="production path; standard assignment",
        snippet=f"11: # AWS config\n12: AWS_KEY = '{masked_secret}'\n13: DEBUG = False",
        line_text=f"AWS_KEY = '{masked_secret}'",
        status=status,
        branch="main",
        branches=("main",),
        commit_sha="1234567890abcdef",
        introduced_commit="1234567890abcdef",
        introduced_at="2026-11-30T10:00:00+00:00",
        removed_commit="fedcba0987654321" if status == "ZOMBIE" else None,
        removed_at="2026-11-30T11:00:00+00:00" if status == "ZOMBIE" else None,
        author_name=author_name,
        author_email="alice@example.com",
        commit_message=commit_message,
    )


def test_db_schema_wal_indexes_and_crud_roundtrip(tmp_path: Path) -> None:
    """Database initializes WAL mode, required indexes, and persists scans/findings."""
    db_file = tmp_path / "leakwatch.db"
    db = Database(db_file)
    db.init_schema()

    conn = sqlite3.connect(db_file)
    try:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(journal_mode).lower() == "wal"

        indexes = {
            row[1]
            for row in conn.execute("PRAGMA index_list('findings');").fetchall()
        }
        assert len(indexes) >= 5
        indexed_cols = set()
        for idx_name in indexes:
            cols = conn.execute(f"PRAGMA index_info('{idx_name}');").fetchall()
            for col in cols:
                indexed_cols.add(col[2])
        assert {"scan_id", "fingerprint", "status", "severity", "confidence"} <= indexed_cols
    finally:
        conn.close()

    created = db.create_scan(
        source_type="local",
        source_target="/tmp/demo-repo",
        repository_label="demo-repo",
        status="RUNNING",
    )
    scan_id = created["id"]
    assert created["status"] == "RUNNING"
    assert created["repository_label"] == "demo-repo"

    f1 = _sample_finding(
        status="ACTIVE",
        severity="CRITICAL",
        confidence="HIGH",
        provider="AWS",
        fingerprint="fp_111",
    )
    f2 = _sample_finding(
        rule_id="stripe-secret-key",
        rule_name="Stripe Live Secret / Restricted Key",
        provider="Stripe",
        severity="HIGH",
        status="ZOMBIE",
        confidence="MEDIUM",
        file_path="billing/stripe.py",
        masked_secret="sk_l************9999",
        fingerprint="fp_222",
        commit_message="Rotate payment key",
    )

    result = ScanResult(
        repository_label="demo-repo",
        repo_path="/tmp/demo-repo",
        repo_type="git",
        is_bare=False,
        default_branch="main",
        commits_scanned=15,
        total_commits=15,
        files_scanned=42,
        findings=[f1, f2],
        timeline=[
            {
                "commit_sha": "1234567890abcdef",
                "short_sha": "1234567",
                "timestamp": "2026-11-30T10:00:00+00:00",
                "author": "Alice Dev",
                "message": "Add config loader",
                "introduced": 1,
                "removed": 0,
            }
        ],
        provider_breakdown=[
            {
                "provider": "AWS",
                "category": "cloud_iam",
                "count": 1,
                "active": 1,
                "zombie": 0,
                "working_tree": 0,
                "highest_severity": "CRITICAL",
            },
            {
                "provider": "Stripe",
                "category": "payments_comms",
                "count": 1,
                "active": 0,
                "zombie": 1,
                "working_tree": 0,
                "highest_severity": "HIGH",
            },
        ],
        cancelled=False,
    )

    inserted = db.insert_findings(scan_id, result.findings)
    assert len(inserted) == 2
    assert inserted[0]["triage_state"] == "OPEN"
    assert inserted[0]["remediation_steps"] == [
        "Deactivate the IAM access key.",
        "Audit CloudTrail logs.",
    ]

    completed = db.update_scan_completion(scan_id, scan_result=result)
    assert completed is not None
    assert completed["status"] == "COMPLETED"
    assert completed["commits_scanned"] == 15
    assert completed["files_scanned"] == 42
    assert completed["findings_count"] == 2
    assert completed["active_count"] == 1
    assert completed["zombie_count"] == 1
    assert completed["high_confidence_count"] == 1
    assert len(completed["timeline"]) == 1
    assert len(completed["provider_breakdown"]) == 2

    scans = db.list_scans(limit=10, offset=0)
    assert len(scans) == 1
    assert scans[0]["id"] == scan_id

    fetched = db.get_scan(scan_id)
    assert fetched is not None
    assert fetched["default_branch"] == "main"

    assert len(db.list_findings(scan_id, status="ZOMBIE")) == 1
    assert len(db.list_findings(scan_id, severity="CRITICAL")) == 1
    assert len(db.list_findings(scan_id, confidence="MEDIUM")) == 1
    assert len(db.list_findings(scan_id, provider="Stripe")) == 1
    assert len(db.list_findings(scan_id, q="billing/stripe")) == 1
    assert len(db.list_findings(scan_id, q="billing_stripe")) == 0  # '_' must not match '/'
    assert db.get_finding(inserted[0]["id"]) is not None

    scan_extra = db.create_scan(
        source_type="local",
        source_target="/tmp/fail-repo",
        repository_label="fail-repo",
    )
    failed = db.update_scan_completion(
        scan_extra["id"],
        status="FAILED",
        error_message="git crashed",
    )
    assert failed is not None
    assert failed["status"] == "FAILED"
    assert failed["error_message"] == "git crashed"
    assert len(db.list_scans(limit=1, offset=0)) == 1
    assert len(db.list_scans(limit=1, offset=1)) == 1
    assert db.delete_scan(scan_extra["id"]) is True

    assert db.delete_scan(scan_id) is True
    assert db.get_scan(scan_id) is None
    assert db.list_findings(scan_id) == []
    assert db.delete_scan(scan_id) is False


def test_triage_and_suppression_persistence_across_scans(tmp_path: Path) -> None:
    """Marking FALSE_POSITIVE with persist_suppression=True auto-suppresses future scans."""
    db = Database(tmp_path / "suppressions.db")
    db.init_schema()

    scan1 = db.create_scan(
        source_type="local",
        source_target="/tmp/repo",
        repository_label="repo",
    )
    finding = _sample_finding(fingerprint="fp_persistent_secret_01")
    inserted1 = db.insert_findings(scan1["id"], [finding])
    assert inserted1[0]["triage_state"] == "OPEN"

    updated = db.update_finding_triage(
        inserted1[0]["id"],
        "FALSE_POSITIVE",
        persist_suppression=True,
        reason="Intentional canary key",
    )
    assert updated is not None
    assert updated["triage_state"] == "FALSE_POSITIVE"
    assert updated["triage_reason"] == "Intentional canary key"

    suppressions = db.list_suppressions()
    assert len(suppressions) == 1
    assert suppressions[0]["fingerprint"] == "fp_persistent_secret_01"
    assert suppressions[0]["triage_state"] == "FALSE_POSITIVE"
    assert suppressions[0]["reason"] == "Intentional canary key"

    with pytest.raises(ValueError):
        db.update_finding_triage(inserted1[0]["id"], "INVALID_STATE")

    scan2 = db.create_scan(
        source_type="local",
        source_target="/tmp/repo",
        repository_label="repo",
    )
    other = _sample_finding(
        fingerprint="fp_brand_new_secret_02",
        file_path="src/new_leak.py",
    )
    inserted2 = db.insert_findings(scan2["id"], [finding, other])
    by_fp = {item["fingerprint"]: item for item in inserted2}

    assert by_fp["fp_persistent_secret_01"]["triage_state"] == "FALSE_POSITIVE"
    assert by_fp["fp_persistent_secret_01"]["triage_reason"] == "Intentional canary key"
    assert by_fp["fp_brand_new_secret_02"]["triage_state"] == "OPEN"

    fp_only = db.list_findings(scan2["id"], triage_state="FALSE_POSITIVE")
    assert len(fp_only) == 1
    assert fp_only[0]["fingerprint"] == "fp_persistent_secret_01"


def test_json_and_html_reports_escape_xss_and_omit_raw_secrets() -> None:
    """JSON and HTML reports serialize safely, escape XSS payloads, and never leak raw secrets."""
    raw_secret = "AKIA" + "IOSFODNN7REALKEY99"
    masked_secret = "AKIA************EY99"
    xss_commit = '<script>alert("xss")</script>'
    xss_path = 'src/"><img src=x onerror=alert(1)>/secrets.py'
    xss_author = 'Bob <script>evil()</script>'

    scan = {
        "id": "scan-abc-123",
        "repository_label": 'repo-<script>alert("repo")</script>',
        "source_type": "local",
        "source_target": "/tmp/repo",
        "repo_type": "git",
        "default_branch": "main",
        "status": "COMPLETED",
        "commits_scanned": 5,
        "total_commits": 5,
        "files_scanned": 12,
        "findings_count": 1,
        "active_count": 1,
        "zombie_count": 0,
        "working_tree_count": 0,
        "high_confidence_count": 1,
        "created_at": "2026-11-30T10:00:00+00:00",
        "completed_at": "2026-11-30T10:00:05+00:00",
        "provider_breakdown": [
            {
                "provider": "AWS",
                "category": "cloud_iam",
                "count": 1,
                "active": 1,
                "zombie": 0,
                "working_tree": 0,
                "highest_severity": "CRITICAL",
            }
        ],
    }
    findings = [
        {
            "id": 1,
            "scan_id": "scan-abc-123",
            "rule_id": "aws-access-key-id",
            "rule_name": "AWS Access Key ID",
            "category": "cloud_iam",
            "provider": "AWS",
            "severity": "CRITICAL",
            "blast_radius": "Full IAM access",
            "remediation_steps": ["Revoke key", "Audit CloudTrail"],
            "docs_url": "javascript:alert(1)",
            "file_path": xss_path,
            "line_number": 7,
            "masked_secret": masked_secret,
            "raw_secret": raw_secret,  # must be stripped/never emitted
            "fingerprint": "fp_xss_test_01",
            "entropy": 3.9,
            "confidence": "HIGH",
            "confidence_reason": "production config",
            "snippet": f"7: KEY = '{masked_secret}' <script>bad()</script>",
            "line_text": f"KEY = '{masked_secret}'",
            "status": "ACTIVE",
            "branch": "main",
            "branches": ["main"],
            "commit_sha": "deadbeef1234",
            "introduced_commit": "deadbeef1234",
            "introduced_at": "2026-11-30T09:50:00+00:00",
            "removed_commit": None,
            "removed_at": None,
            "author_name": xss_author,
            "author_email": "bob@example.com",
            "commit_message": xss_commit,
            "triage_state": "OPEN",
            "triage_reason": None,
        }
    ]

    json_text = render_json_report(scan, findings)
    parsed = json.loads(json_text)
    assert parsed["scan"]["id"] == "scan-abc-123"
    assert len(parsed["findings"]) == 1
    assert "raw_secret" not in parsed["findings"][0]
    assert raw_secret not in json_text

    html_text = render_html_report(scan, findings)
    assert html_text.lstrip().startswith("<!DOCTYPE html>")
    assert "</html>" in html_text
    assert masked_secret in html_text
    assert raw_secret not in html_text
    assert "<script>" not in html_text
    assert "<img src=x onerror=alert(1)>" not in html_text
    assert "javascript:alert(1)" not in html_text
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_text
    assert "&lt;script&gt;alert(&quot;repo&quot;)&lt;/script&gt;" in html_text


def test_precommit_script_and_yaml_block_staged_secrets_and_allow_clean_code(tmp_path: Path) -> None:
    """Standalone pre-commit script parses cleanly, blocks staged secrets, and passes clean code."""
    script_src = render_precommit_script()
    ast.parse(script_src)

    yaml_text = render_precommit_yaml()
    parsed_yaml = yaml.safe_load(yaml_text)
    assert isinstance(parsed_yaml, dict)
    assert parsed_yaml["repos"][0]["repo"] == "local"
    assert parsed_yaml["repos"][0]["hooks"][0]["id"] == "leakwatch-secret-scan"

    hook_path = tmp_path / "leakwatch-pre-commit.py"
    hook_path.write_text(script_src, encoding="utf-8")

    repo_dir = tmp_path / "sample-repo"
    repo_dir.mkdir()

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=True,
        )

    git("init")
    git("config", "user.name", "Test User")
    git("config", "user.email", "test@example.com")

    # 1. Clean code + placeholder .env.example should pass with exit code 0
    (repo_dir / "app.py").write_text("def greet(name: str) -> str:\n    return f'hello {name}'\n", encoding="utf-8")
    (repo_dir / ".env.example").write_text("OPENAI_API_KEY=your_openai_api_key_placeholder\n", encoding="utf-8")
    git("add", "app.py", ".env.example")

    clean_run = subprocess.run(
        [sys.executable, str(hook_path)],
        cwd=repo_dir,
        capture_output=True,
        text=True,
    )
    assert clean_run.returncode == 0, clean_run.stderr + clean_run.stdout

    # 2. Staged .env with a real-looking secret must fail non-zero and mask the raw secret
    raw_aws_key = "AKIA" + "9Q7Z3M2K8L4N6P5R"
    (repo_dir / ".env").write_text(
        f"AWS_ACCESS_KEY_ID={raw_aws_key}\n",
        encoding="utf-8",
    )
    git("add", ".env")

    blocked_run = subprocess.run(
        [sys.executable, str(hook_path)],
        cwd=repo_dir,
        capture_output=True,
        text=True,
    )
    assert blocked_run.returncode != 0
    combined_output = blocked_run.stdout + blocked_run.stderr
    assert ".env" in combined_output
    assert raw_aws_key not in combined_output
