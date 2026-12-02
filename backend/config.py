"""Application configuration and default scan settings for LeakWatch."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

_DEFAULT_IGNORED_FILENAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "Cargo.lock",
        "composer.lock",
        "Gemfile.lock",
        "go.sum",
        "Pipfile.lock",
        "uv.lock",
        ".DS_Store",
    }
)

_DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        "__pycache__",
        ".pytest_cache",
        ".next",
        ".cache",
        "coverage",
        "vendor",
        "target",
    }
)


@dataclass(frozen=True)
class Settings:
    """Runtime paths, server port, and scanner resource limits."""

    base_dir: Path
    db_path: Path
    cache_dir: Path
    demo_repo_dir: Path
    frontend_dist_dir: Path
    port: int = 8001
    default_max_commits: int = 500
    max_blob_bytes: int = 1_048_576
    ignored_filenames: frozenset[str] = _DEFAULT_IGNORED_FILENAMES
    ignored_dirs: frozenset[str] = _DEFAULT_IGNORED_DIRS


def get_settings() -> Settings:
    """Build Settings anchored at the leakwatch/ directory."""
    base_dir = Path(__file__).resolve().parent.parent
    raw_port = os.getenv("LEAKWATCH_PORT") or os.getenv("PORT") or "8001"
    try:
        port = int(raw_port)
    except ValueError:
        port = 8001

    data_override = os.getenv("LEAKWATCH_DATA_DIR")
    if data_override:
        storage_root = Path(data_override)
    elif os.getenv("VERCEL"):
        storage_root = Path("/tmp/leakwatch")
    else:
        storage_root = base_dir

    return Settings(
        base_dir=base_dir,
        db_path=storage_root / "data" / "leakwatch.db",
        cache_dir=storage_root / ".cache",
        demo_repo_dir=storage_root / ".demo-repo",
        frontend_dist_dir=base_dir / "frontend" / "dist",
        port=port,
    )
