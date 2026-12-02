"""Deterministic synthetic demo repository seeder for LeakWatch."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from backend.config import get_settings

_SEED_MARKER = ".leakwatch-demo-seed"


def _run_git(
    repo_dir: Path,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
) -> str:
    """Execute a git command inside repo_dir and raise on failure."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    result = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        env=merged_env,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _commit(
    repo_dir: Path,
    message: str,
    timestamp: str,
    author_name: str = "Demo Engineer",
    author_email: str = "demo-eng@leakwatch.local",
) -> None:
    """Stage all changes and create a deterministic commit."""
    _run_git(repo_dir, ["add", "-A"])
    commit_env = {
        "GIT_AUTHOR_NAME": author_name,
        "GIT_AUTHOR_EMAIL": author_email,
        "GIT_AUTHOR_DATE": timestamp,
        "GIT_COMMITTER_NAME": author_name,
        "GIT_COMMITTER_EMAIL": author_email,
        "GIT_COMMITTER_DATE": timestamp,
    }
    _run_git(repo_dir, ["commit", "-m", message], env=commit_env)


def _is_already_seeded(target_dir: Path) -> bool:
    """Return True if target_dir already holds a valid 6-commit LeakWatch demo repo."""
    if not (target_dir / ".git").is_dir():
        return False
    try:
        count = int(_run_git(target_dir, ["rev-list", "--count", "HEAD"]))
        status = _run_git(target_dir, ["status", "--porcelain"])
    except (subprocess.CalledProcessError, ValueError):
        return False
    return count >= 6 and status == "" and (target_dir / _SEED_MARKER).is_file()


def seed_demo_repo(target_dir: Path | None = None) -> Path:
    """Create or reuse a deterministic 6-commit synthetic git repo with active, zombie, and mock secrets."""
    repo_dir = Path(target_dir) if target_dir is not None else get_settings().demo_repo_dir

    if _is_already_seeded(repo_dir):
        return repo_dir

    if repo_dir.exists():
        # Clean partial/stale state while preserving directory if it's an empty mount
        for child in list(repo_dir.iterdir()):
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
    else:
        repo_dir.mkdir(parents=True, exist_ok=True)

    _run_git(repo_dir, ["init", "-b", "main"])
    _run_git(repo_dir, ["config", "user.name", "Demo Engineer"])
    _run_git(repo_dir, ["config", "user.email", "demo-eng@leakwatch.local"])

    # Commit 1: Initial README + test file with intentional dummy/mock placeholders
    (repo_dir / "README.md").write_text(
        "# Acme FinTech Service\n\n"
        "Synthetic demonstration repository for LeakWatch secret lifecycle auditing.\n",
        encoding="utf-8",
    )
    (repo_dir / "tests").mkdir(parents=True, exist_ok=True)
    synth_stripe = "sk_" + "live_Synth51N9xYzAbCdEfGhIjKlMn"
    synth_github = "ghp_" + "Synth9aBcDeFgHiJkLmNoPqRsTuVwXyZ1234"
    (repo_dir / "tests" / "test_auth.py").write_text(
        '"""Unit tests for auth helpers using intentional placeholder strings."""\n\n'
        'MOCK_API_KEY = "YOUR_API_KEY_HERE"\n'
        'TEST_SECRET = "test_secret_example"\n'
        f'TEST_STRIPE_FIXTURE = "{synth_stripe}"\n',
        encoding="utf-8",
    )
    _commit(repo_dir, "chore: initialize service scaffold and auth unit tests", "2026-10-01T09:00:00Z")

    # Commit 2: .env committed with synthetic AWS key and Postgres URI (later deleted -> ZOMBIE)
    (repo_dir / ".env").write_text(
        "AWS_ACCESS_KEY_ID=" + "AKIA" + "SYNTH9X8W7V6U5T4\n"
        "DATABASE_URL=postgres://admin:S3cr3tPass99@db.internal:5432/prod\n",
        encoding="utf-8",
    )
    _commit(repo_dir, "chore: add local environment configuration", "2026-10-03T11:30:00Z")

    # Commit 3: src/payments.py adds Stripe key (stays ACTIVE) and GitHub token (later removed -> ZOMBIE)
    (repo_dir / "src").mkdir(parents=True, exist_ok=True)
    (repo_dir / "src" / "payments.py").write_text(
        '"""Payment processing gateway client."""\n\n'
        f'STRIPE_API_KEY = "{synth_stripe}"\n'
        f'GITHUB_BACKUP_TOKEN = "{synth_github}"\n\n'
        "def charge_customer(amount_cents: int) -> dict[str, int]:\n"
        '    return {"amount_cents": amount_cents}\n',
        encoding="utf-8",
    )
    _commit(repo_dir, "feat: add payment gateway and backup release token", "2026-10-05T14:15:00Z")

    # Commit 4: Developer deletes .env and removes GitHub token from src/payments.py -> ZOMBIE secrets
    _run_git(repo_dir, ["rm", ".env"])
    (repo_dir / "src" / "payments.py").write_text(
        '"""Payment processing gateway client."""\n\n'
        f'STRIPE_API_KEY = "{synth_stripe}"\n\n'
        "def charge_customer(amount_cents: int) -> dict[str, int]:\n"
        '    return {"amount_cents": amount_cents}\n',
        encoding="utf-8",
    )
    _commit(repo_dir, "fix: remove .env and deprecated backup token", "2026-10-08T16:45:00Z")

    # Commit 5: Add config/staging.yml with internal endpoint and JWT secret (ACTIVE in HEAD)
    (repo_dir / "config").mkdir(parents=True, exist_ok=True)
    (repo_dir / "config" / "staging.yml").write_text(
        'api_endpoint: "https://api.staging.internal:8443/v1"\n'
        'jwt_secret: "xK9mP2vL8qZ4wR7nB"\n',
        encoding="utf-8",
    )
    _commit(repo_dir, "chore: add staging deployment configuration", "2026-10-10T10:20:00Z")

    # Commit 6: Add clean app bootstrap reading runtime env vars + seed marker
    (repo_dir / "src" / "app.py").write_text(
        '"""Application entrypoint reading credentials from environment variables."""\n\n'
        "import os\n\n"
        "def load_runtime_config() -> dict[str, str | None]:\n"
        "    return {\n"
        '        "aws_key": os.environ.get("AWS_ACCESS_KEY_ID"),\n'
        '        "database_url": os.getenv("DATABASE_URL"),\n'
        "    }\n",
        encoding="utf-8",
    )
    (repo_dir / _SEED_MARKER).write_text("leakwatch-demo-v1\n", encoding="utf-8")
    _commit(repo_dir, "refactor: load database and cloud credentials from env", "2026-10-12T12:00:00Z")

    return repo_dir


if __name__ == "__main__":
    created_path = seed_demo_repo()
    print(f"Seeded LeakWatch demo repository at: {created_path}")
