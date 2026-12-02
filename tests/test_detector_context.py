"""Tests for LeakWatch context/AST false-positive scorer and line detector."""

from __future__ import annotations

import re

from backend.config import get_settings
from backend.engine.context import ContextAssessment, assess_context
from backend.engine.detector import (
    DetectionMatch,
    is_binary_bytes,
    mask_secret,
    scan_text_lines,
    secret_fingerprint,
    should_skip_path,
)
from backend.engine.rules import RULES


def test_mask_secret_short_and_long() -> None:
    """Short secrets (<= 8 chars) are fully masked; longer secrets hide all middle chars."""
    assert mask_secret("") == ""
    assert mask_secret("abc123") == "******"
    assert mask_secret("12345678") == "********"
    assert mask_secret("123456789") == "1234*6789"
    assert mask_secret("ghp_1234567890abcdef") == "ghp_************cdef"


def test_secret_fingerprint_deterministic_24_char_hex() -> None:
    """Fingerprints are deterministic 24-char lowercase hex scoped by rule_id and secret."""
    secret = "ghp_" + "9aBcDeFgHiJkLmNoPqRsTuVwXyZ123456789"
    fp1 = secret_fingerprint("github-pat", secret)
    fp2 = secret_fingerprint("github-pat", secret)
    fp3 = secret_fingerprint("openai-api-key", secret)

    assert fp1 == fp2
    assert fp1 != fp3
    assert len(fp1) == 24
    assert re.fullmatch(r"[0-9a-f]{24}", fp1) is not None


def test_real_secrets_detected_high_confidence_and_redacted() -> None:
    """Real AWS, GitHub, Stripe, and DB URI secrets return HIGH confidence with full redaction."""
    aws_key = "AKIA" + "Z9X8W7V6U5T4S3R2"
    gh_token = "ghp_" + "9aBcDeFgHiJkLmNoPqRsTuVwXyZ9x8w7v6u5"
    stripe_secret = "sk_" + "live_51N9xYzAbCdEfGhIjKlMnOpQr"
    env_text = "\n".join(
        [
            f"AWS_ACCESS_KEY_ID={aws_key}",
            f"GITHUB_TOKEN={gh_token}",
            f"STRIPE_SECRET={stripe_secret}",
            "DATABASE_URL=postgres://admin:S3cr3tPass99@db.internal:5432/prod",
        ]
    )
    raw_secrets = [
        aws_key,
        gh_token,
        stripe_secret,
        "S3cr3tPass99",
    ]

    matches = scan_text_lines(".env", env_text)
    rule_ids = {m.rule_id for m in matches}
    assert {
        "aws-access-key-id",
        "github-pat",
        "stripe-secret-key",
        "database-uri-credentials",
    } <= rule_ids

    for match in matches:
        assert isinstance(match, DetectionMatch)
        assert match.confidence == "HIGH"
        assert re.fullmatch(r"[0-9a-f]{24}", match.fingerprint) is not None
        assert match.masked_secret in match.line_text
        assert match.masked_secret in match.snippet
        for raw in raw_secrets:
            assert raw not in match.masked_secret
            assert raw not in match.line_text
            assert raw not in match.snippet


def test_test_fixture_and_dummy_assignment_suppressed_to_low() -> None:
    """Secrets in test paths or assigned to dummy/placeholder identifiers downgrade to LOW."""
    stripe_rule = next(r for r in RULES if r.rule_id == "stripe-secret-key")
    stripe_sample = "sk_" + "live_51N9xYzAbCdEfGhIjKlMnOpQr"
    dummy_stripe = "sk_" + "live_example_placeholder"

    test_file_content = f'STRIPE_KEY = "{stripe_sample}"\n'
    suppressed = scan_text_lines("tests/test_payments.py", test_file_content, include_low_confidence=False)
    assert suppressed == []

    included = scan_text_lines("tests/test_payments.py", test_file_content, include_low_confidence=True)
    assert len(included) == 1
    assert included[0].confidence == "LOW"
    assert "test" in included[0].confidence_reason.lower()

    dummy_line = f'DUMMY_KEY = "{dummy_stripe}"'
    assessment = assess_context(
        file_path="src/payments.py",
        line=dummy_line,
        raw_secret=dummy_stripe,
        rule=stripe_rule,
        file_content=dummy_line,
    )
    assert isinstance(assessment, ContextAssessment)
    assert assessment.confidence == "LOW"
    assert assessment.suppress_by_default is True
    assert assessment.reason

    assert scan_text_lines("src/payments.py", dummy_line, include_low_confidence=False) == []

    mock_var_line = f'MOCK_STRIPE_KEY = "{stripe_sample}"'
    assert scan_text_lines("src/payments.py", mock_var_line, include_low_confidence=False) == []


def test_python_ast_context_avoids_false_positives_and_catches_real_assignments() -> None:
    """Python AST distinguishes env lookups, annotations, docstrings, and comments from real secrets."""
    generic_rule = next(r for r in RULES if r.rule_id == "generic-secret-assignment")
    stripe_rule = next(r for r in RULES if r.rule_id == "stripe-secret-key")
    stripe_sample = "sk_" + "live_51N9xYzAbCdEfGhIjKlMnOpQr"

    py_source = f'''"""Module docs: example api_key = "{stripe_sample}"."""

import os

ENV_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY")
FALLBACK_NAME = os.getenv("{stripe_sample}")
ANNOTATED_ONLY: "{stripe_sample}"

# api_key = "real_random_9kLmP4xQ8zR2vN7w"

def get_secret() -> str:
    """Docstring sample: api_key = "{stripe_sample}"."""
    return os.environ["AWS_SECRET_ACCESS_KEY"]

API_SECRET = "real_random_9kLmP4xQ8zR2vN7w"
'''

    # Direct AST context assertions
    getenv_assessment = assess_context(
        "src/config.py",
        f'FALLBACK_NAME = os.getenv("{stripe_sample}")',
        stripe_sample,
        stripe_rule,
        file_content=py_source,
    )
    assert getenv_assessment.confidence == "LOW"
    assert getenv_assessment.suppress_by_default is True

    annotation_assessment = assess_context(
        "src/config.py",
        f'ANNOTATED_ONLY: "{stripe_sample}"',
        stripe_sample,
        stripe_rule,
        file_content=py_source,
    )
    assert annotation_assessment.confidence == "LOW"
    assert annotation_assessment.suppress_by_default is True

    docstring_assessment = assess_context(
        "src/config.py",
        f'    """Docstring sample: api_key = "{stripe_sample}"."""',
        stripe_sample,
        stripe_rule,
        file_content=py_source,
    )
    assert docstring_assessment.confidence == "LOW"
    assert docstring_assessment.suppress_by_default is True

    real_assessment = assess_context(
        "src/config.py",
        'API_SECRET = "real_random_9kLmP4xQ8zR2vN7w"',
        "real_random_9kLmP4xQ8zR2vN7w",
        generic_rule,
        file_content=py_source,
    )
    assert real_assessment.confidence in {"MEDIUM", "HIGH"}
    assert real_assessment.suppress_by_default is False

    matches = scan_text_lines("src/config.py", py_source, include_low_confidence=False)
    assert len(matches) == 1
    assert matches[0].line_number == 15
    assert matches[0].confidence in {"MEDIUM", "HIGH"}
    assert "real_random_9kLmP4xQ8zR2vN7w" not in matches[0].line_text


def test_yaml_json_and_dotenv_context_scoring() -> None:
    """Config parsers score real YAML/JSON/.env secrets while suppressing .env.example and metadata."""
    yaml_text = 'jwt_secret: "xK9mP2vL8qZ4wR7nB"\n'
    yaml_matches = scan_text_lines("config/staging.yml", yaml_text)
    assert len(yaml_matches) == 1
    assert yaml_matches[0].confidence in {"MEDIUM", "HIGH"}

    stripe_sample = "sk_" + "live_51N9xYzAbCdEfGhIjKlMnOpQr"
    stripe_desc = "sk_" + "live_98K7mP6qZ5vL4wR3nB2tY1uI"
    json_text = (
        '{\n'
        f'  "stripe_key": "{stripe_sample}",\n'
        f'  "description": "{stripe_desc}"\n'
        '}\n'
    )
    json_matches = scan_text_lines("config/settings.json", json_text, include_low_confidence=False)
    assert len(json_matches) == 1
    assert json_matches[0].confidence == "HIGH"
    assert "stripe_key" in json_matches[0].confidence_reason

    example_env = "DB_PASSWORD=S3cr3tPass99!prod\n"
    assert scan_text_lines(".env.example", example_env, include_low_confidence=False) == []


def test_path_filtering_and_binary_bytes() -> None:
    """Ignored filenames, directories, binary extensions, and binary bytes are skipped."""
    settings = get_settings()

    assert should_skip_path("package-lock.json", settings) is True
    assert should_skip_path("node_modules/foo/bar.js", settings) is True
    assert should_skip_path("assets/logo.png", settings) is True
    assert should_skip_path("src/payments.py", settings) is False

    sample_secret_line = 'API_KEY="xK9mP2vL8qZ4wR7nB"'
    assert scan_text_lines("package-lock.json", sample_secret_line) == []
    assert scan_text_lines("node_modules/foo/bar.js", sample_secret_line) == []

    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"
    assert is_binary_bytes(png_bytes) is True
    assert is_binary_bytes(b"API_KEY=ghp_1234567890abcdef\n") is False
    assert is_binary_bytes(b"") is False


def test_min_entropy_filter_rejects_low_entropy_strings() -> None:
    """Repeated low-entropy strings matching generic regexes are filtered out."""
    low_entropy_code = 'api_key = "aaaaaaaaaaaaaaaaaaaa"\n'
    assert scan_text_lines("src/app.py", low_entropy_code, include_low_confidence=True) == []


def test_python_unassigned_call_with_hardcoded_secret_is_not_suppressed() -> None:
    """Hardcoded secrets passed directly to unassigned Python calls are still flagged."""
    webhook = "https://hooks.slack.com/" + "services/T9K8L7M6N/B9P8Q7R6S/9aBcDeFgHiJkLmNoPqRsTuVw"
    py_source = (
        'def init_clients() -> None:\n'
        '    connect("postgres://admin:S3cr3tPass99@db.internal:5432/prod")\n'
        f'    notify("{webhook}")\n'
    )
    matches = scan_text_lines("src/worker.py", py_source, include_low_confidence=False)
    rule_ids = {m.rule_id for m in matches}
    assert {"database-uri-credentials", "slack-webhook-url"} <= rule_ids
    for match in matches:
        assert match.confidence == "HIGH"
        assert "S3cr3tPass99" not in match.line_text
        assert "9aBcDeFgHiJkLmNoPqRsTuVw" not in match.line_text
