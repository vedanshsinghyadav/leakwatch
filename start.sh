#!/usr/bin/env bash
# ==============================================================================
#  LeakWatch — Local Startup Script
#  Starts the Git Secret Lifecycle & Zombie Exposure Auditor at :8001
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"
FRONTEND_DIR="$SCRIPT_DIR/frontend"
DIST_INDEX="$FRONTEND_DIR/dist/index.html"
PORT="${LEAKWATCH_PORT:-8001}"
REBUILD=false

for arg in "$@"; do
  case "$arg" in
    --rebuild)
      REBUILD=true
      ;;
    -h|--help)
      echo "Usage: ./start.sh [--rebuild]"
      echo "  --rebuild   Reinstall Python/Node dependencies and rebuild frontend/dist"
      echo "  LEAKWATCH_PORT (env)  Override server port (default: 8001)"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

echo ""
echo "  LeakWatch — Git Secret Lifecycle & Zombie Exposure Auditor"
echo "  ----------------------------------------------------------"

# 1. Check Python 3.10+
if ! command -v python3 >/dev/null 2>&1; then
  echo "  [ERROR] python3 not found. Please install Python 3.10+." >&2
  exit 1
fi
PY_VERSION=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
PY_MAJOR=${PY_VERSION%%.*}
PY_MINOR=${PY_VERSION##*.}
if [ "$PY_MAJOR" -lt 3 ] || { [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 10 ]; }; then
  echo "  [ERROR] Python 3.10+ required (found $PY_VERSION)." >&2
  exit 1
fi
echo "  [OK] Python $PY_VERSION"

# 2. Check git binary
if ! command -v git >/dev/null 2>&1; then
  echo "  [ERROR] git not found. LeakWatch requires the git CLI." >&2
  exit 1
fi
echo "  [OK] $(git --version)"

# 3. Create or reuse leakwatch/.venv
if [ ! -d "$VENV_DIR" ]; then
  echo "  [..] Creating virtual environment at $VENV_DIR..."
  python3 -m venv "$VENV_DIR"
fi
# shellcheck source=/dev/null
source "$VENV_DIR/bin/activate"
echo "  [OK] Activated $VENV_DIR"

# 4. Install Python requirements
STAMP="$VENV_DIR/.requirements.stamp"
if [ "$REBUILD" = true ] || [ ! -f "$STAMP" ] || [ "$SCRIPT_DIR/requirements.txt" -nt "$STAMP" ]; then
  echo "  [..] Installing Python dependencies..."
  python -m pip install --quiet --upgrade pip
  python -m pip install --quiet -r "$SCRIPT_DIR/requirements.txt"
  touch "$STAMP"
  echo "  [OK] Python dependencies up to date"
else
  echo "  [OK] Python dependencies cached"
fi

# 5. Build frontend SPA if missing or --rebuild requested
if [ "$REBUILD" = true ] || [ ! -f "$DIST_INDEX" ]; then
  if ! command -v npm >/dev/null 2>&1; then
    echo "  [ERROR] npm not found, cannot build frontend/dist." >&2
    exit 1
  fi
  echo "  [..] Building frontend SPA..."
  (
    cd "$FRONTEND_DIR"
    if [ "$REBUILD" = true ] || [ ! -d "node_modules" ]; then
      npm install --no-audit --no-fund
    fi
    npm run build
  )
  echo "  [OK] Frontend built at $DIST_INDEX"
else
  echo "  [OK] Frontend build ready"
fi

# 6. Ensure target port is free
if command -v lsof >/dev/null 2>&1 && lsof -ti "tcp:$PORT" >/dev/null 2>&1; then
  echo "  [ERROR] Port $PORT is already in use." >&2
  echo "          Stop the existing process or set LEAKWATCH_PORT=<other>." >&2
  exit 1
fi

echo ""
echo "  Starting LeakWatch on http://127.0.0.1:$PORT"
echo "  Note: LeakWatch is strictly passive; it never validates leaked tokens against third-party APIs."
echo ""

cd "$SCRIPT_DIR"
exec "$VENV_DIR/bin/uvicorn" backend.main:app --host 127.0.0.1 --port "$PORT"
