"""Tests for LeakWatch configuration, Shannon entropy, placeholder heuristics, and rules."""

from __future__ import annotations

import json
from pathlib import Path

from backend.config import Settings, get_settings
from backend.engine.entropy import looks_like_placeholder, shannon_entropy
from backend.engine.rules import RULES, DetectionRule, get_rules_catalog


def test_settings_defaults_and_port_override(monkeypatch) -> None:
    """Settings anchors paths under the project root and honors LEAKWATCH_PORT."""
    monkeypatch.delenv("LEAKWATCH_PORT", raising=False)
    monkeypatch.delenv("PORT", raising=False)
    monkeypatch.delenv("LEAKWATCH_DATA_DIR", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    settings = get_settings()
    assert isinstance(settings, Settings)
    assert settings.base_dir == Path(__file__).resolve().parent.parent
    assert settings.db_path == settings.base_dir / "data" / "leakwatch.db"
    assert settings.cache_dir == settings.base_dir / ".cache"
    assert settings.demo_repo_dir == settings.base_dir / ".demo-repo"
    assert settings.frontend_dist_dir == settings.base_dir / "frontend" / "dist"
    assert settings.port == 8001
    assert settings.default_max_commits == 500
    assert settings.max_blob_bytes == 1_048_576
    assert "package-lock.json" in settings.ignored_filenames
    assert "node_modules" in settings.ignored_dirs

    monkeypatch.setenv("LEAKWATCH_PORT", "8099")
    overridden = get_settings()
    assert overridden.port == 8099

    monkeypatch.setenv("LEAKWATCH_PORT", "not-a-port")
    fallback = get_settings()
    assert fallback.port == 8001


def test_shannon_entropy_distinguishes_random_from_repeated() -> None:
    """Shannon entropy returns 0.0 for empty/repeated inputs and high values for random strings."""
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert shannon_entropy("abababababab") == 1.0
    assert shannon_entropy("xK9#mP2$vL8qZ4!wR7nB") > 3.8


def test_placeholder_detection() -> None:
    """Placeholder detector flags dummy markers and templates while preserving random secrets."""
    assert looks_like_placeholder("YOUR_API_KEY_HERE") is True
    assert looks_like_placeholder("changeme123") is True
    assert looks_like_placeholder("AKIAIOSFODNN7EXAMPLE") is True
    assert looks_like_placeholder("   ") is True
    assert looks_like_placeholder("${API_SECRET_KEY}") is True
    assert looks_like_placeholder("xxxxxxxxxxxx") is True
    assert looks_like_placeholder("9fK2mP8xQ4wL7vN3rT6z") is False


def test_rules_catalog_has_25_plus_unique_rules() -> None:
    """Rule catalog contains >= 25 unique rules with valid metadata and JSON-serializable catalog."""
    assert len(RULES) >= 25
    ids = [r.rule_id for r in RULES]
    assert len(ids) == len(set(ids))
    for rule in RULES:
        assert isinstance(rule, DetectionRule)
        assert rule.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        assert rule.min_entropy >= 0.0
        assert len(rule.remediation_steps) >= 1
        assert rule.docs_url.startswith("https://")

    catalog = get_rules_catalog()
    assert len(catalog) == len(RULES)
    assert all(
        {"rule_id", "name", "category", "provider", "severity", "blast_radius", "remediation_steps", "docs_url"}
        <= item.keys()
        for item in catalog
    )
    json.dumps(catalog)


def test_representative_rules_match_expected_secrets() -> None:
    """Key provider rules match realistic synthetic tokens and extract the secret capture group."""
    rules_by_id = {r.rule_id: r for r in RULES}

    samples = [
        ("aws-access-key-id", "AWS_ACCESS_KEY_ID=" + "AKIA" + "Z9X8W7V6U5T4S3R2", "AKIA" + "Z9X8W7V6U5T4S3R2"),
        ("github-pat", "token = '" + "ghp_" + "9aBcDeFgHiJkLmNoPqRsTuVwXyZ123456789'", "ghp_" + "9aBcDeFgHiJkLmNoPqRsTuVwXyZ123456789"),
        ("google-api-key", "GEMINI_KEY=AIzaSyD9xK2mP8qZ4vL7wR3nB5tY1uI6oP0aS9d", "AIzaSyD9xK2mP8qZ4vL7wR3nB5tY1uI6oP0aS9d"),
        ("stripe-secret-key", "STRIPE_KEY=" + "sk_" + "live_51N9xYzAbCdEfGhIjKlMnOpQr", "sk_" + "live_51N9xYzAbCdEfGhIjKlMnOpQr"),
        ("private-key-pem", "-----BEGIN OPENSSH PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----"),
        ("database-uri-credentials", "DATABASE_URL=postgres://admin:S3cr3tPass99@db.internal:5432/prod", "S3cr3tPass99"),
        ("dotenv-sensitive-assignment", "DB_PASSWORD=S3cr3tPass99!prod", "S3cr3tPass99!prod"),
        ("dotenv-sensitive-assignment", 'export API_KEY = "xK9mP2vL8qZ4wR7nB" # prod', "xK9mP2vL8qZ4wR7nB"),
        ("dotenv-sensitive-assignment", "API_KEY='xK9mP2vL8qZ4wR7nB'", "xK9mP2vL8qZ4wR7nB"),
        ("dotenv-sensitive-assignment", "API_KEY=xK9mP2vL8qZ4wR7nB#inline", "xK9mP2vL8qZ4wR7nB"),
        ("groq-api-key", "GROQ_API_KEY=" + "gsk_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4", "gsk_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4"),
        ("supabase-access-token", "SUPABASE_TOKEN=" + "sbp_" + "0123456789abcdef0123456789abcdef01234567", "sbp_" + "0123456789abcdef0123456789abcdef01234567"),
        ("vercel-access-token", "VERCEL_TOKEN=" + "vcp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz12", "vcp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz12"),
        ("linear-api-key", "LINEAR_KEY=" + "lin_api_" + "AbCdEfGhIjKlMnOpQrStUvWxYz12345678", "lin_api_" + "AbCdEfGhIjKlMnOpQrStUvWxYz12345678"),
        ("notion-integration-token", "NOTION_TOKEN=" + "ntn_" + "12345678901" + "AbCdEfGhIjKlMnOpQrStUvWxYz12345678", "ntn_" + "12345678901" + "AbCdEfGhIjKlMnOpQrStUvWxYz12345678"),
        ("resend-api-key", "RESEND_API_KEY=" + "re_" + "12345678_" + "AbCdEfGhIjKlMnOpQrStUvWx", "re_" + "12345678_" + "AbCdEfGhIjKlMnOpQrStUvWx"),
    ]
    for rule_id, line, expected_secret in samples:
        rule = rules_by_id[rule_id]
        match = rule.pattern.search(line)
        assert match is not None, f"Rule {rule_id} failed to match sample line"
        assert match.group(rule.secret_group) == expected_secret


def test_dotenv_rule_ignores_code_env_lookups_and_mismatched_quotes() -> None:
    """dotenv-sensitive-assignment must not trigger on standard runtime env/config lookups."""
    dotenv_rule = next(r for r in RULES if r.rule_id == "dotenv-sensitive-assignment")

    non_matching_lines = [
        'API_KEY = os.getenv("API_KEY")',
        'API_KEY=os.getenv("API_KEY")',
        "AUTH_TOKEN = process.env.AUTH_TOKEN",
        "AUTH_TOKEN=process.env.AUTH_TOKEN",
        "secret_key = config.get_secret()",
        "API_KEY=helper.fetch_secret()",
        'API_KEY = os.environ["API_KEY"]',
        'API_KEY=os.environ["API_KEY"]',
        'API_KEY = "unclosed_secret_12345',
        """API_KEY = "mismatched_quote_12345'""",
        "API_KEY = unquoted_with_spaces_123",
        "api_key=lowercase_unquoted_12345",
    ]
    for line in non_matching_lines:
        assert dotenv_rule.pattern.search(line) is None, f"Unexpected match on: {line}"
