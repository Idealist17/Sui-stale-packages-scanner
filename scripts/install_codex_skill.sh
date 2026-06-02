#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
SKILL_NAME="sui-stale-package-scan"
SKILL_SRC="$ROOT_DIR/skills/$SKILL_NAME"
SKILL_DST="$CODEX_HOME/skills/$SKILL_NAME"
USER_BIN="$HOME/.local/bin"
PY_USER_BASE="$(python3 - <<'PY'
import site
print(site.getuserbase())
PY
)"
PY_USER_BIN="$PY_USER_BASE/bin"

python3 -m pip install --user --break-system-packages -e "$ROOT_DIR"
mkdir -p "$USER_BIN"
if [ -x "$PY_USER_BIN/$SKILL_NAME" ]; then
  ln -sf "$PY_USER_BIN/$SKILL_NAME" "$USER_BIN/$SKILL_NAME"
fi
mkdir -p "$CODEX_HOME/skills"
rm -rf "$SKILL_DST"
cp -R "$SKILL_SRC" "$SKILL_DST"

echo "Installed CLI and skill:"
echo "  CLI   -> $USER_BIN/$SKILL_NAME"
echo "  Skill -> $SKILL_DST"
echo "Restart Codex to pick up new skills."
