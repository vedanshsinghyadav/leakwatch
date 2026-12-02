"""Line-by-line secret detector, path/binary filters, secret masking, and fingerprinting."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from backend.config import Settings, get_settings
from backend.engine.context import ConfidenceLevel, assess_context
from backend.engine.entropy import shannon_entropy
from backend.engine.rules import RULES, DetectionRule

_BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".webp",
        ".ico",
        ".tiff",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".mov",
        ".avi",
        ".wav",
        ".flac",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".wasm",
        ".sqlite",
        ".db",
    }
)

_MINIFIED_SUFFIXES: tuple[str, ...] = (".min.js", ".min.css", ".map")

_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

_ALLOWED_TEXT_CONTROLS: frozenset[int] = frozenset({8, 9, 10, 12, 13})


@dataclass(frozen=True)
class DetectionMatch:
    """Redacted secret detection finding produced for a single source line."""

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
    confidence: ConfidenceLevel
    confidence_reason: str
    snippet: str
    line_text: str


def mask_secret(raw_secret: str) -> str:
    """Mask a secret value so middle characters are always hidden."""
    length = len(raw_secret)
    if length == 0:
        return ""
    if length <= 8:
        return "*" * length
    prefix = raw_secret[:4]
    suffix = raw_secret[-4:]
    return f"{prefix}{'*' * (length - 8)}{suffix}"


def secret_fingerprint(rule_id: str, raw_secret: str) -> str:
    """Compute a deterministic 24-char SHA-256 fingerprint for deduplication and triage."""
    payload = f"{rule_id}:{raw_secret}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def should_skip_path(file_path: str, settings: Settings | None = None) -> bool:
    """Return True if a path falls in ignored directories, lockfiles, or binary assets."""
    normalized = file_path.replace("\\", "/").strip()
    if not normalized:
        return True

    active_settings = settings or get_settings()
    parts = [part for part in normalized.split("/") if part and part != "."]
    if not parts:
        return True

    dir_parts = parts[:-1]
    if any(part in active_settings.ignored_dirs for part in dir_parts):
        return True

    filename = parts[-1]
    if filename in active_settings.ignored_filenames:
        return True

    lower_name = filename.lower()
    if lower_name.endswith(_MINIFIED_SUFFIXES):
        return True

    suffix = Path(lower_name).suffix
    if suffix in _BINARY_EXTENSIONS:
        return True

    return False


def is_binary_bytes(data: bytes) -> bool:
    """Heuristically identify binary payloads via null bytes, UTF-8 decoding, and control chars."""
    if not data:
        return False

    sample = data[:8192]
    if b"\x00" in sample:
        return True

    decoded: str | None = None
    for trim in range(0, 4):
        chunk = sample[: len(sample) - trim] if trim else sample
        if not chunk:
            break
        try:
            decoded = chunk.decode("utf-8")
            break
        except UnicodeDecodeError:
            continue

    if decoded is None:
        return True

    control_count = sum(
        1 for byte in sample if byte < 32 and byte not in _ALLOWED_TEXT_CONTROLS
    )
    if control_count / len(sample) > 0.30:
        return True

    return False


def _rule_priority(rule: DetectionRule) -> tuple[int, int]:
    """Rank rules so provider-specific high-severity signatures win over generic fallbacks."""
    if rule.rule_id == "generic-secret-assignment":
        specificity = 0
    elif rule.rule_id == "dotenv-sensitive-assignment":
        specificity = 1
    else:
        specificity = 2
    return (specificity, _SEVERITY_RANK.get(rule.severity, 0))


def _redact_text(line: str, replacements: list[tuple[str, str]]) -> str:
    """Replace all raw secrets present in a line with their masked previews."""
    redacted = line
    for raw_secret, masked in replacements:
        if raw_secret in redacted:
            redacted = redacted.replace(raw_secret, masked)
    return redacted


def _build_redacted_snippet(
    lines: list[str],
    line_number: int,
    replacements: list[tuple[str, str]],
) -> str:
    """Build a 3-line context snippet centered on line_number with all secrets redacted."""
    start = max(1, line_number - 1)
    end = min(len(lines), line_number + 1)
    snippet_lines = [
        f"{idx}: {_redact_text(lines[idx - 1], replacements)}"
        for idx in range(start, end + 1)
    ]
    return "\n".join(snippet_lines)


def scan_text_lines(
    file_path: str,
    text: str,
    include_low_confidence: bool = False,
    settings: Settings | None = None,
) -> list[DetectionMatch]:
    """Scan decoded text line-by-line, score context, and return redacted findings."""
    active_settings = settings or get_settings()
    if should_skip_path(file_path, active_settings):
        return []

    if not text or len(text.encode("utf-8", errors="ignore")) > active_settings.max_blob_bytes:
        return []

    lines = text.splitlines()
    best_per_secret: dict[tuple[int, str], tuple[DetectionRule, float]] = {}
    all_replacements: dict[str, str] = {}

    for line_idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                try:
                    raw_secret = match.group(rule.secret_group)
                except IndexError:
                    raw_secret = match.group(0)

                if not raw_secret:
                    continue

                entropy = shannon_entropy(raw_secret)
                if entropy < rule.min_entropy:
                    continue

                all_replacements.setdefault(raw_secret, mask_secret(raw_secret))
                key = (line_idx, raw_secret)
                existing = best_per_secret.get(key)
                if existing is None or _rule_priority(rule) > _rule_priority(existing[0]):
                    best_per_secret[key] = (rule, entropy)

    if not best_per_secret:
        return []

    sorted_replacements = sorted(
        all_replacements.items(),
        key=lambda item: len(item[0]),
        reverse=True,
    )

    findings: list[DetectionMatch] = []
    for (line_idx, raw_secret), (rule, entropy) in sorted(
        best_per_secret.items(),
        key=lambda item: (item[0][0], -_rule_priority(item[1][0])[0], -_rule_priority(item[1][0])[1]),
    ):
        line = lines[line_idx - 1]
        assessment = assess_context(
            file_path=file_path,
            line=line,
            raw_secret=raw_secret,
            rule=rule,
            file_content=text,
            line_number=line_idx,
        )
        if assessment.suppress_by_default and not include_low_confidence:
            continue

        masked = all_replacements[raw_secret]
        findings.append(
            DetectionMatch(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                category=rule.category,
                provider=rule.provider,
                severity=rule.severity,
                blast_radius=rule.blast_radius,
                remediation_steps=rule.remediation_steps,
                docs_url=rule.docs_url,
                file_path=file_path,
                line_number=line_idx,
                masked_secret=masked,
                fingerprint=secret_fingerprint(rule.rule_id, raw_secret),
                entropy=round(entropy, 3),
                confidence=assessment.confidence,
                confidence_reason=assessment.reason,
                snippet=_build_redacted_snippet(lines, line_idx, sorted_replacements),
                line_text=_redact_text(line, sorted_replacements),
            )
        )

    return findings
