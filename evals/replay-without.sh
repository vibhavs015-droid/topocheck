#!/usr/bin/env bash
# Control-side replay for the split-screen demo: inspect the same fixture using
# ordinary shell tools, without invoking topocheck. Every line shown is the
# real output of a command against the fixture; no metrics are fabricated.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: evals/replay-without.sh [--dir <path>] [--delay <seconds>]

Replays a manual env/code comparison (the Control arm) using shell tools only.
If --dir is omitted, uses TOPOCHECK_DEMO_DIR or creates a demo fixture through
setup-demo-tmux.sh --fixture-only.

Options:
  --dir <path>       Fixture directory to inspect
  --delay <seconds>  Pause between steps for on-screen readability (default 0)
  -h, --help         Show this help
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DIR="${TOPOCHECK_DEMO_DIR:-}"
DELAY="${TOPOCHECK_REPLAY_DELAY:-0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      if [[ $# -lt 2 ]]; then
        echo "replay-without.sh: --dir requires a path" >&2
        exit 2
      fi
      DIR="$2"
      shift 2
      ;;
    --delay)
      if [[ $# -lt 2 ]]; then
        echo "replay-without.sh: --delay requires seconds" >&2
        exit 2
      fi
      DELAY="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "replay-without.sh: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$DIR" ]]; then
  DIR="$(bash "$SCRIPT_DIR/setup-demo-tmux.sh" --fixture-only)"
fi
if [[ ! -d "$DIR" ]]; then
  echo "replay-without.sh: fixture directory not found: $DIR" >&2
  exit 2
fi

pause() {
  if [[ "$DELAY" != "0" && "$DELAY" != "0.0" ]]; then
    sleep "$DELAY"
  fi
}

printf 'CONTROL ARM: manual replay without topocheck\n'
printf 'fixture: %s\n' "$DIR"
pause

printf '\n$ ls -1A %s\n' "[fixture]"
(cd "$DIR" && ls -1A)
pause

printf '\n$ cut -d= -f1 .env.example | sort\n'
(cd "$DIR" && cut -d= -f1 .env.example 2>/dev/null | sort)
pause

printf '\n$ cut -d= -f1 .env | sort   # key names only\n'
(cd "$DIR" && grep -v '^[[:space:]]*#' .env 2>/dev/null | cut -d= -f1 | sort)
pause

printf '\n$ grep -rhoE '\''os\.Getenv\\("[A-Za-z_][A-Za-z0-9_]*"\\)'\'' --include='\''*.go'\'' .\n'
(cd "$DIR" && grep -rhoE 'os\.Getenv\("[A-Za-z_][A-Za-z0-9_]*"\)' --include='*.go' . 2>/dev/null || true)
pause

printf '\n$ compare code-required keys with .env keys\n'
CODE_KEYS="$(cd "$DIR" && (grep -rhoE 'os\.Getenv\("[A-Za-z_][A-Za-z0-9_]*"\)' --include='*.go' . 2>/dev/null || true) | sed -E 's/.*"([^"]+)".*/\1/' | sed '/^$/d' | sort -u)"
ENV_KEYS="$(cd "$DIR" && grep -v '^[[:space:]]*#' .env 2>/dev/null | cut -d= -f1 | sed '/^$/d' | sort -u)"
MISSING_KEYS="$(comm -23 <(printf '%s\n' "$CODE_KEYS") <(printf '%s\n' "$ENV_KEYS") | sed '/^$/d')"
if [[ -n "$MISSING_KEYS" ]]; then
  printf 'missing from .env:\n%s\n' "$MISSING_KEYS"
else
  printf 'no code-required keys missing from .env\n'
fi
pause

printf '\nManual control replay complete. Compare with the treatment pane.\n'
