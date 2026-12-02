"""Audit report exporters (JSON, XSS-safe OLED HTML) and standalone pre-commit hook."""

from __future__ import annotations

import csv
import html
import io
import json
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from backend.engine.entropy import _PLACEHOLDER_MARKERS
from backend.engine.rules import RULES

_EXCLUDED_SECRET_KEYS: frozenset[str] = frozenset({"raw_secret", "secret", "plaintext_secret"})


def _esc(value: Any) -> str:
    """HTML-escape any dynamic value with quote escaping against XSS."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _safe_http_url(url: Any) -> str | None:
    """Allow only http/https documentation URLs in anchor href attributes."""
    if not url:
        return None
    text = str(url).strip()
    if text.startswith("https://") or text.startswith("http://"):
        return text
    return None


def _sanitize_record(record: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow-sanitized copy of a scan or finding dictionary without raw secrets."""
    return {
        key: value
        for key, value in record.items()
        if key not in _EXCLUDED_SECRET_KEYS
    }


def _compute_summary(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate finding counts by status, severity, confidence, and triage state."""
    by_status = Counter(str(f.get("status", "UNKNOWN")) for f in findings)
    by_severity = Counter(str(f.get("severity", "UNKNOWN")) for f in findings)
    by_confidence = Counter(str(f.get("confidence", "UNKNOWN")) for f in findings)
    by_triage = Counter(str(f.get("triage_state", "OPEN")) for f in findings)
    return {
        "total_findings": len(findings),
        "by_status": {
            "ACTIVE": by_status.get("ACTIVE", 0),
            "ZOMBIE": by_status.get("ZOMBIE", 0),
            "WORKING_TREE": by_status.get("WORKING_TREE", 0),
        },
        "by_severity": {
            "CRITICAL": by_severity.get("CRITICAL", 0),
            "HIGH": by_severity.get("HIGH", 0),
            "MEDIUM": by_severity.get("MEDIUM", 0),
            "LOW": by_severity.get("LOW", 0),
        },
        "by_confidence": {
            "HIGH": by_confidence.get("HIGH", 0),
            "MEDIUM": by_confidence.get("MEDIUM", 0),
            "LOW": by_confidence.get("LOW", 0),
        },
        "by_triage_state": dict(sorted(by_triage.items())),
    }


def render_json_report(scan: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    """Render a formatted, secret-safe JSON security audit report."""
    sanitized_scan = _sanitize_record(scan)
    sanitized_findings = [_sanitize_record(item) for item in findings]
    payload = {
        "tool": "LeakWatch",
        "report_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan": sanitized_scan,
        "summary": _compute_summary(sanitized_findings),
        "findings": sanitized_findings,
    }
    return json.dumps(payload, indent=2, default=str)


def _csv_safe_cell(value: Any) -> str:
    """Escape values to prevent CSV formula injection in spreadsheet tools."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def render_csv_report(scan: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    """Render a secret-safe CSV report of all audit findings."""
    _sanitize_record(scan)
    sanitized_findings = [_sanitize_record(item) for item in findings]
    columns = [
        "id",
        "rule_id",
        "rule_name",
        "provider",
        "severity",
        "confidence",
        "status",
        "triage_state",
        "file_path",
        "line_number",
        "masked_secret",
        "fingerprint",
        "introduced_commit",
        "introduced_at",
        "removed_commit",
        "removed_at",
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(columns)
    for item in sanitized_findings:
        writer.writerow([_csv_safe_cell(item.get(col)) for col in columns])
    return buf.getvalue()


def _sarif_level(severity: Any) -> str:
    """Map LeakWatch severity levels to SARIF 2.1.0 result levels."""
    sev = str(severity or "MEDIUM").upper()
    if sev in {"CRITICAL", "HIGH"}:
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def render_sarif_report(scan: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    """Render a SARIF 2.1.0 report compatible with GitHub Code Scanning and IDE viewers."""
    sanitized_scan = _sanitize_record(scan)
    sanitized_findings = [_sanitize_record(item) for item in findings]
    rules_by_id = {rule.rule_id: rule for rule in RULES}

    driver_rules: list[dict[str, Any]] = []
    seen_rule_ids: set[str] = set()
    for item in sanitized_findings:
        rule_id = str(item.get("rule_id") or "unknown-rule")
        if rule_id in seen_rule_ids:
            continue
        seen_rule_ids.add(rule_id)
        rule_meta = rules_by_id.get(rule_id)
        driver_rules.append(
            {
                "id": rule_id,
                "name": rule_meta.name if rule_meta else str(item.get("rule_name") or rule_id),
                "shortDescription": {
                    "text": rule_meta.name if rule_meta else str(item.get("rule_name") or rule_id),
                },
                "fullDescription": {
                    "text": rule_meta.blast_radius if rule_meta else "Detected credential exposure.",
                },
                "helpUri": rule_meta.docs_url if rule_meta else "https://owasp.org/www-project-top-ten/",
                "defaultConfiguration": {
                    "level": _sarif_level(rule_meta.severity if rule_meta else item.get("severity")),
                },
                "properties": {
                    "provider": rule_meta.provider if rule_meta else item.get("provider", "Unknown"),
                    "severity": rule_meta.severity if rule_meta else item.get("severity", "MEDIUM"),
                },
            }
        )

    results: list[dict[str, Any]] = []
    for item in sanitized_findings:
        rule_id = str(item.get("rule_id") or "unknown-rule")
        file_path = str(item.get("file_path") or "unknown").replace("\\", "/")
        line_number = max(1, int(item.get("line_number") or 1))
        status = str(item.get("status") or "ACTIVE")
        masked = str(item.get("masked_secret") or "****")
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(item.get("severity")),
                "message": {
                    "text": f"[{status}] {item.get('rule_name') or rule_id} ({item.get('provider') or 'Unknown'}) — {masked}",
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": file_path,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": line_number,
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": str(item.get("fingerprint") or item.get("id") or ""),
                },
                "properties": {
                    "lifecycleStatus": status,
                    "confidence": item.get("confidence", "MEDIUM"),
                    "triageState": item.get("triage_state", "OPEN"),
                    "provider": item.get("provider", "Unknown"),
                    "maskedSecret": masked,
                    "introducedCommit": item.get("introduced_commit"),
                    "removedCommit": item.get("removed_commit"),
                },
            }
        )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LeakWatch",
                        "semanticVersion": "1.1.0",
                        "rules": driver_rules,
                    }
                },
                "automationDetails": {
                    "id": f"leakwatch/{sanitized_scan.get('id', 'scan')}",
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, default=str)


def _badge_class(prefix: str, value: Any) -> str:
    """Normalize a badge value into a safe CSS modifier token."""
    normalized = re.sub(r"[^a-z0-9_-]+", "-", str(value or "unknown").lower()).strip("-")
    return f"{prefix}-{normalized or 'unknown'}"


def render_html_report(scan: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    """Render a self-contained OLED-dark HTML security audit report with strict XSS escaping."""
    sanitized_scan = _sanitize_record(scan)
    sanitized_findings = [_sanitize_record(item) for item in findings]
    summary = _compute_summary(sanitized_findings)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    repo_label = _esc(sanitized_scan.get("repository_label") or "Repository Audit")
    scan_id = _esc(sanitized_scan.get("id") or "N/A")
    source_type = _esc(sanitized_scan.get("source_type") or "local")
    source_target = _esc(sanitized_scan.get("source_target") or "")
    default_branch = _esc(sanitized_scan.get("default_branch") or "N/A")
    status = _esc(sanitized_scan.get("status") or "COMPLETED")
    commits_scanned = int(sanitized_scan.get("commits_scanned") or 0)
    files_scanned = int(sanitized_scan.get("files_scanned") or 0)
    completed_at = _esc(sanitized_scan.get("completed_at") or generated_at)

    provider_rows_html: list[str] = []
    breakdown = sanitized_scan.get("provider_breakdown") or []
    for entry in breakdown:
        if not isinstance(entry, dict):
            continue
        provider_rows_html.append(
            "<tr>"
            f"<td>{_esc(entry.get('provider', 'Unknown'))}</td>"
            f"<td><span class=\"badge {_badge_class('sev', entry.get('highest_severity'))}\">{_esc(entry.get('highest_severity', 'LOW'))}</span></td>"
            f"<td>{int(entry.get('active', 0))}</td>"
            f"<td>{int(entry.get('zombie', 0))}</td>"
            f"<td>{int(entry.get('working_tree', 0))}</td>"
            f"<td><strong>{int(entry.get('count', 0))}</strong></td>"
            "</tr>"
        )

    if not provider_rows_html:
        provider_section = '<p class="muted">No provider exposures recorded for this scan.</p>'
    else:
        provider_section = (
            '<div class="table-wrap"><table><thead><tr>'
            "<th>Provider</th><th>Peak Severity</th><th>Active</th><th>Zombie</th><th>Working Tree</th><th>Total</th>"
            "</tr></thead><tbody>"
            + "".join(provider_rows_html)
            + "</tbody></table></div>"
        )

    finding_cards_html: list[str] = []
    for idx, finding in enumerate(sanitized_findings, start=1):
        sev = finding.get("severity", "LOW")
        st = finding.get("status", "ACTIVE")
        conf = finding.get("confidence", "MEDIUM")
        triage = finding.get("triage_state", "OPEN")
        remediation_steps = finding.get("remediation_steps") or []
        if isinstance(remediation_steps, (list, tuple)) and remediation_steps:
            steps_html = "".join(f"<li>{_esc(step)}</li>" for step in remediation_steps)
            remediation_block = f"<ol class=\"remediation-list\">{steps_html}</ol>"
        else:
            remediation_block = '<p class="muted">Rotate the credential and purge it from repository history.</p>'

        safe_docs = _safe_http_url(finding.get("docs_url"))
        docs_html = (
            f'<a class="docs-link" href="{_esc(safe_docs)}" target="_blank" rel="noopener noreferrer">Provider Rotation Docs</a>'
            if safe_docs
            else ""
        )

        branches_raw = finding.get("branches") or []
        branches_text = ", ".join(str(b) for b in branches_raw) if isinstance(branches_raw, (list, tuple)) and branches_raw else str(finding.get("branch") or "N/A")
        introduced_commit = finding.get("introduced_commit") or finding.get("commit_sha") or "N/A"
        removed_commit = finding.get("removed_commit") or "Still present"
        author = finding.get("author_name") or "Unknown"
        author_email = finding.get("author_email") or ""
        author_display = f"{author} <{author_email}>" if author_email else author
        commit_msg = finding.get("commit_message") or "N/A"
        triage_reason = finding.get("triage_reason")

        triage_reason_html = (
            f'<div class="meta-item"><span class="meta-label">Triage Note</span><span class="meta-val">{_esc(triage_reason)}</span></div>'
            if triage_reason
            else ""
        )

        finding_cards_html.append(
            f"""
            <article class="finding-card">
              <div class="finding-header">
                <div class="finding-title-group">
                  <span class="finding-index">#{idx}</span>
                  <h3>{_esc(finding.get("rule_name") or finding.get("rule_id"))}</h3>
                  <span class="provider-pill">{_esc(finding.get("provider") or "Generic")}</span>
                </div>
                <div class="badge-row">
                  <span class="badge {_badge_class('sev', sev)}">{_esc(sev)}</span>
                  <span class="badge {_badge_class('status', st)}">{_esc(st)}</span>
                  <span class="badge {_badge_class('conf', conf)}">CONF: {_esc(conf)}</span>
                  <span class="badge {_badge_class('triage', triage)}">{_esc(triage)}</span>
                </div>
              </div>

              <div class="location-bar">
                <code class="file-path">{_esc(finding.get("file_path"))}:{int(finding.get("line_number") or 0)}</code>
                <span class="secret-preview">Secret: <code>{_esc(finding.get("masked_secret"))}</code></span>
                <span class="fingerprint">FP: <code>{_esc(finding.get("fingerprint"))}</code></span>
                <span class="entropy">Entropy: <code>{_esc(finding.get("entropy"))}</code></span>
              </div>

              <pre class="snippet"><code>{_esc(finding.get("snippet") or finding.get("line_text") or "")}</code></pre>

              <div class="meta-grid">
                <div class="meta-item"><span class="meta-label">Blast Radius</span><span class="meta-val">{_esc(finding.get("blast_radius"))}</span></div>
                <div class="meta-item"><span class="meta-label">Confidence Reason</span><span class="meta-val">{_esc(finding.get("confidence_reason"))}</span></div>
                <div class="meta-item"><span class="meta-label">Branches</span><span class="meta-val"><code>{_esc(branches_text)}</code></span></div>
                <div class="meta-item"><span class="meta-label">Introduced Commit</span><span class="meta-val"><code>{_esc(introduced_commit)}</code> ({_esc(finding.get("introduced_at") or "N/A")})</span></div>
                <div class="meta-item"><span class="meta-label">Removed Commit</span><span class="meta-val"><code>{_esc(removed_commit)}</code></span></div>
                <div class="meta-item"><span class="meta-label">Author</span><span class="meta-val">{_esc(author_display)}</span></div>
                <div class="meta-item"><span class="meta-label">Commit Message</span><span class="meta-val">{_esc(commit_msg)}</span></div>
                {triage_reason_html}
              </div>

              <div class="remediation-box">
                <div class="remediation-head">
                  <strong>Remediation Playbook</strong>
                  {docs_html}
                </div>
                {remediation_block}
              </div>
            </article>
            """
        )

    findings_section = (
        "".join(finding_cards_html)
        if finding_cards_html
        else '<div class="empty-state">No secret exposures detected in this audit.</div>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>LeakWatch Security Audit — {repo_label}</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #07080c;
      --surface: #10131a;
      --surface-2: #161b24;
      --border: #242b3a;
      --text: #f3f4f6;
      --muted: #9ca3af;
      --accent: #38bdf8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #38bdf8;
      --zombie: #a855f7;
      --ok: #10b981;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 32px 20px 64px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      line-height: 1.5;
    }}
    .container {{ max-width: 1120px; margin: 0 auto; }}
    header.hero {{
      background: linear-gradient(145deg, #111520 0%, #0b0d13 100%);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 24px 28px;
      margin-bottom: 24px;
    }}
    .brand-row {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 10px;
    }}
    .brand {{
      font-size: 12px;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: var(--accent);
      font-weight: 700;
    }}
    h1 {{ margin: 0 0 8px; font-size: 26px; font-weight: 700; }}
    h2 {{ margin: 0 0 14px; font-size: 18px; font-weight: 600; color: #e5e7eb; }}
    h3 {{ margin: 0; font-size: 16px; font-weight: 600; }}
    .submeta {{
      display: flex;
      flex-wrap: wrap;
      gap: 16px;
      font-size: 13px;
      color: var(--muted);
    }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12.5px;
      background: #090b10;
      border: 1px solid #1f2533;
      padding: 2px 6px;
      border-radius: 5px;
      color: #e2e8f0;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }}
    .kpi-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }}
    .kpi-value {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
    .kpi-danger {{ color: var(--critical); }}
    .kpi-zombie {{ color: var(--zombie); }}
    .kpi-warn {{ color: var(--medium); }}
    .section-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 22px;
      margin-bottom: 24px;
    }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
    .finding-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 16px;
    }}
    .finding-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 12px;
    }}
    .finding-title-group {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .finding-index {{ color: var(--muted); font-family: ui-monospace, monospace; font-size: 13px; }}
    .provider-pill {{
      font-size: 12px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      padding: 2px 8px;
      border-radius: 999px;
      color: #cbd5e1;
    }}
    .badge-row {{ display: flex; gap: 6px; flex-wrap: wrap; }}
    .badge {{
      display: inline-block;
      padding: 3px 8px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
      border: 1px solid transparent;
    }}
    .sev-critical {{ background: rgba(239,68,68,0.16); color: #fca5a5; border-color: rgba(239,68,68,0.4); }}
    .sev-high {{ background: rgba(249,115,22,0.16); color: #fdba74; border-color: rgba(249,115,22,0.4); }}
    .sev-medium {{ background: rgba(234,179,8,0.16); color: #fde047; border-color: rgba(234,179,8,0.4); }}
    .sev-low {{ background: rgba(56,189,248,0.16); color: #7dd3fc; border-color: rgba(56,189,248,0.4); }}
    .status-active {{ background: rgba(239,68,68,0.18); color: #fecaca; border-color: rgba(239,68,68,0.45); }}
    .status-zombie {{ background: rgba(168,85,247,0.18); color: #e9d5ff; border-color: rgba(168,85,247,0.45); }}
    .status-working-tree {{ background: rgba(245,158,11,0.18); color: #fde68a; border-color: rgba(245,158,11,0.45); }}
    .conf-high {{ background: rgba(16,185,129,0.16); color: #6ee7b7; border-color: rgba(16,185,129,0.38); }}
    .conf-medium {{ background: rgba(56,189,248,0.14); color: #bae6fd; border-color: rgba(56,189,248,0.35); }}
    .conf-low {{ background: rgba(156,163,175,0.14); color: #d1d5db; border-color: rgba(156,163,175,0.35); }}
    .triage-open {{ background: #1e2430; color: #e5e7eb; border-color: #334155; }}
    .triage-false-positive, .triage-resolved {{ background: rgba(16,185,129,0.12); color: #a7f3d0; border-color: rgba(16,185,129,0.35); }}
    .triage-acknowledged {{ background: rgba(234,179,8,0.12); color: #fef08a; border-color: rgba(234,179,8,0.35); }}
    .location-bar {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
      font-size: 13px;
      color: var(--muted);
      margin-bottom: 12px;
    }}
    pre.snippet {{
      margin: 0 0 14px;
      padding: 12px 14px;
      background: #06080c;
      border: 1px solid #1e2533;
      border-radius: 8px;
      overflow-x: auto;
    }}
    pre.snippet code {{
      background: transparent;
      border: none;
      padding: 0;
      white-space: pre;
      display: block;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 10px 16px;
      margin-bottom: 14px;
      font-size: 13px;
    }}
    .meta-item {{ display: flex; flex-direction: column; gap: 2px; }}
    .meta-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
    .meta-val {{ color: #e5e7eb; word-break: break-word; }}
    .remediation-box {{
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
      font-size: 13px;
    }}
    .remediation-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 6px;
    }}
    .docs-link {{ color: var(--accent); text-decoration: none; font-size: 12.5px; }}
    .docs-link:hover {{ text-decoration: underline; }}
    .remediation-list {{ margin: 6px 0 0 18px; padding: 0; color: #d1d5db; }}
    .empty-state {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 32px;
      text-align: center;
      color: var(--ok);
      font-weight: 600;
    }}
    .muted {{ color: var(--muted); margin: 0; }}
  </style>
</head>
<body>
  <div class="container">
    <header class="hero">
      <div class="brand-row">
        <span class="brand">LeakWatch Security Audit Report</span>
        <span class="muted">Scan ID: <code>{scan_id}</code> · Status: <strong>{status}</strong></span>
      </div>
      <h1>{repo_label}</h1>
      <div class="submeta">
        <span>Source: <code>{source_type}</code> ({source_target})</span>
        <span>Default Branch: <code>{default_branch}</code></span>
        <span>Commits Scanned: <strong>{commits_scanned}</strong></span>
        <span>Files Scanned: <strong>{files_scanned}</strong></span>
        <span>Completed: {completed_at}</span>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Total Findings</div>
        <div class="kpi-value">{summary["total_findings"]}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Active Exposures</div>
        <div class="kpi-value kpi-danger">{summary["by_status"]["ACTIVE"]}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Zombie History</div>
        <div class="kpi-value kpi-zombie">{summary["by_status"]["ZOMBIE"]}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Working Tree</div>
        <div class="kpi-value kpi-warn">{summary["by_status"]["WORKING_TREE"]}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Critical / High</div>
        <div class="kpi-value">{summary["by_severity"]["CRITICAL"] + summary["by_severity"]["HIGH"]}</div>
      </div>
    </section>

    <section class="section-card">
      <h2>Provider Exposure Breakdown</h2>
      {provider_section}
    </section>

    <section>
      <h2>Detected Secret Findings ({len(sanitized_findings)})</h2>
      {findings_section}
    </section>
  </div>
</body>
</html>
"""


def render_precommit_script() -> str:
    """Render a 100% standalone Python 3 pre-commit hook script using stdlib only."""
    serialized_rules: list[str] = []
    for rule in RULES:
        portable_flags = 0
        if rule.pattern.flags & re.IGNORECASE:
            portable_flags |= int(re.IGNORECASE)
        if rule.pattern.flags & re.MULTILINE:
            portable_flags |= int(re.MULTILINE)
        remediation_hint = (
            rule.remediation_steps[0]
            if rule.remediation_steps
            else "Remove the hardcoded secret and rotate the credential."
        )
        serialized_rules.append(
            "    ("
            f"{rule.rule_id!r}, "
            f"{rule.name!r}, "
            f"{rule.severity!r}, "
            f"re.compile({rule.pattern.pattern!r}, {portable_flags}), "
            f"{rule.secret_group!r}, "
            f"{rule.min_entropy!r}, "
            f"{remediation_hint!r}"
            "),"
        )

    rules_block = "\n".join(serialized_rules)
    markers_repr = repr(tuple(_PLACEHOLDER_MARKERS))

    return f'''#!/usr/bin/env python3
"""Standalone LeakWatch pre-commit hook (Python 3 stdlib only)."""

from __future__ import annotations

import math
import re
import subprocess
import sys
from collections import Counter
from pathlib import PurePosixPath

_IGNORED_DIRS = frozenset({{
    ".git", "node_modules", ".venv", "venv", "dist", "build",
    "__pycache__", ".pytest_cache", ".next", ".cache", "coverage", "vendor", "target",
}})

_IGNORED_FILENAMES = frozenset({{
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Cargo.lock", "composer.lock", "Gemfile.lock", "go.sum", "Pipfile.lock",
    "uv.lock", ".DS_Store", ".env.example", ".env.sample", ".env.template", ".env.dist",
}})

_BINARY_EXTENSIONS = frozenset({{
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".tiff", ".pdf",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".woff", ".woff2",
    ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".flac",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo", ".class", ".jar",
    ".wasm", ".sqlite", ".db",
}})

_MINIFIED_SUFFIXES = (".min.js", ".min.css", ".map")

_PLACEHOLDER_MARKERS = {markers_repr}
_TEMPLATE_RE = re.compile(r"^(?:\\$\\{{[^}}]+\\}}|\\{{\\{{[^}}]+\\}}\\}}|<[^>]+>)$")

_SEVERITY_RANK = {{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}}

_RULES = (
{rules_block}
)


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _looks_like_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if _TEMPLATE_RE.match(stripped):
        return True
    lowered = stripped.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    unique_chars = set(lowered)
    if len(unique_chars) <= 2 or unique_chars <= {{"*", "x", "-"}}:
        return True
    return False


def _mask_secret(raw_secret: str) -> str:
    length = len(raw_secret)
    if length == 0:
        return ""
    if length <= 8:
        return "*" * length
    return f"{{raw_secret[:4]}}{{'*' * (length - 8)}}{{raw_secret[-4:]}}"


def _should_skip_path(file_path: str) -> bool:
    normalized = file_path.replace("\\\\", "/").strip()
    if not normalized:
        return True
    parts = [part for part in normalized.split("/") if part and part != "."]
    if not parts:
        return True
    if any(part in _IGNORED_DIRS for part in parts[:-1]):
        return True
    filename = parts[-1]
    if filename in _IGNORED_FILENAMES:
        return True
    lower_name = filename.lower()
    if lower_name.endswith(_MINIFIED_SUFFIXES):
        return True
    if PurePosixPath(lower_name).suffix in _BINARY_EXTENSIONS:
        return True
    return False


def _rule_priority(rule_id: str, severity: str) -> tuple[int, int]:
    if rule_id == "generic-secret-assignment":
        specificity = 0
    elif rule_id == "dotenv-sensitive-assignment":
        specificity = 1
    else:
        specificity = 2
    return (specificity, _SEVERITY_RANK.get(severity, 0))


def _scan_staged_diff(diff_text: str) -> list[tuple[str, int, str, str, str, str]]:
    hunk_re = re.compile(r"^@@ -\\d+(?:,\\d+)? \\+(\\d+)(?:,\\d+)? @@")
    current_file: str | None = None
    skip_current = False
    new_line_no = 0
    best_per_key: dict[tuple[str, int, str], tuple[str, str, str, str]] = {{}}

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            current_file = None
            skip_current = False
            continue
        if raw_line.startswith("+++ "):
            target = raw_line[4:].rstrip("\\r\\n")
            if target == "/dev/null":
                current_file = None
                skip_current = True
            else:
                if target.startswith("b/"):
                    target = target[2:]
                current_file = target
                skip_current = _should_skip_path(target)
            continue
        if raw_line.startswith("--- ") or raw_line.startswith("Binary files "):
            continue
        if current_file is None or skip_current:
            continue
        hunk_match = hunk_re.match(raw_line)
        if hunk_match:
            new_line_no = int(hunk_match.group(1))
            continue
        if raw_line.startswith("+"):
            line = raw_line[1:]
            line_num = new_line_no
            new_line_no += 1
            if "\\x00" in line or not line.strip():
                continue
            for rule_id, name, severity, pattern, secret_group, min_entropy, hint in _RULES:
                for match in pattern.finditer(line):
                    try:
                        raw_secret = match.group(secret_group)
                    except IndexError:
                        raw_secret = match.group(0)
                    if not raw_secret:
                        continue
                    if _looks_like_placeholder(raw_secret):
                        continue
                    if _shannon_entropy(raw_secret) < min_entropy:
                        continue
                    key = (current_file, line_num, raw_secret)
                    existing = best_per_key.get(key)
                    if existing is None or _rule_priority(rule_id, severity) > _rule_priority(existing[0], existing[2]):
                        best_per_key[key] = (rule_id, name, severity, hint)
        elif raw_line.startswith(" "):
            new_line_no += 1

    findings: list[tuple[str, int, str, str, str, str]] = []
    for (file_path, line_num, raw_secret), (rule_id, name, severity, hint) in sorted(best_per_key.items()):
        findings.append((file_path, line_num, severity, name, _mask_secret(raw_secret), hint))
    return findings


def main() -> int:
    try:
        proc = subprocess.run(
            [
                "git",
                "-c",
                "diff.noprefix=false",
                "-c",
                "core.quotePath=false",
                "diff",
                "--cached",
                "--no-color",
                "-U0",
                "--diff-filter=ACMR",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError:
        sys.stderr.write("[LeakWatch] git executable not found; skipping pre-commit scan.\\n")
        return 0

    if proc.returncode != 0:
        sys.stderr.write("[LeakWatch] Unable to inspect staged diff; skipping pre-commit scan.\\n")
        return 0

    if not proc.stdout.strip():
        return 0

    findings = _scan_staged_diff(proc.stdout)
    if not findings:
        return 0

    sys.stderr.write(f"\\n[LeakWatch] Blocked commit: detected {{len(findings)}} potential secret(s) in staged changes:\\n")
    for file_path, line_num, severity, name, masked, hint in findings:
        sys.stderr.write(f"  - {{file_path}}:{{line_num}} [{{severity}}] {{name}} ({{masked}})\\n")
        sys.stderr.write(f"    Fix: {{hint}}\\n")
    sys.stderr.write("\\nRemove staged secrets or replace with environment variables before committing.\\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def render_precommit_yaml() -> str:
    """Render a local .pre-commit-config.yaml entry invoking LeakWatch's standalone hook."""
    return (
        "repos:\n"
        "  - repo: local\n"
        "    hooks:\n"
        "      - id: leakwatch-secret-scan\n"
        "        name: LeakWatch Secret Scanner\n"
        "        entry: python3 .git/hooks/leakwatch-pre-commit.py\n"
        "        language: system\n"
        "        pass_filenames: false\n"
        "        stages: [pre-commit]\n"
    )
