#!/usr/bin/env bash
# Prepare a deterministic split-screen tmux demo for topocheck.
# Left pane (CONTROL) replays a manual diagnosis without topocheck.
# Right pane (TREATMENT) is left ready for the VHS demo to type the real
# topocheck command. All displayed results come from live commands; the demo
# fabricates no timing, accuracy, or token metrics.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: evals/setup-demo-tmux.sh [--fixture-only] [--dir <path>] [--session <name>]

Options:
  --fixture-only   Create the demo fixture, print its path, and exit
  --dir <path>     Fixture directory (default: a fresh mktemp directory)
  --session <name> tmux session name (default: topocheck-demo)
  -h, --help       Show this help

Environment:
  TOPOCHECK_DEMO_DIR      Default fixture directory
  TOPOCHECK_DEMO_SESSION  Default tmux session name
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

FIXTURE_ONLY=0
DEMO_DIR="${TOPOCHECK_DEMO_DIR:-}"
SESSION="${TOPOCHECK_DEMO_SESSION:-topocheck-demo}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fixture-only)
      FIXTURE_ONLY=1
      shift
      ;;
    --dir)
      if [[ $# -lt 2 ]]; then
        echo "setup-demo-tmux.sh: --dir requires a path" >&2
        exit 2
      fi
      DEMO_DIR="$2"
      shift 2
      ;;
    --session)
      if [[ $# -lt 2 ]]; then
        echo "setup-demo-tmux.sh: --session requires a name" >&2
        exit 2
      fi
      SESSION="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "setup-demo-tmux.sh: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$DEMO_DIR" ]]; then
  DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/topocheck-demo.XXXXXX")"
fi
if [[ -e "$DEMO_DIR" && ! -d "$DEMO_DIR" ]]; then
  echo "setup-demo-tmux.sh: fixture path exists and is not a directory: $DEMO_DIR" >&2
  exit 2
fi
mkdir -p "$DEMO_DIR"

write_fixture() {
  local dir="$1"
  cat > "$dir/.env.example" <<'EOF'
DATABASE_URL=CHANGE_ME
JWT_SECRET=CHANGE_ME
API_TOKEN=CHANGE_ME
EOF
  cat > "$dir/.env" <<'EOF'
# Demo fixture: key names matter, values are harmless local placeholders.
JWT_SECRET=demo-local-value
API_TOKEN=demo-local-value
EOF
  cat > "$dir/main.go" <<'EOF'
package main

import "os"

func main() {
	_ = os.Getenv("DATABASE_URL")
	_ = os.Getenv("JWT_SECRET")
	_ = os.Getenv("API_TOKEN")
}
EOF
  cat > "$dir/compose.yaml" <<'EOF'
services:
  api:
    image: example.invalid/topocheck-demo:latest
    ports:
      - "8080:8080"
    environment:
      DATABASE_URL: ${DATABASE_URL}
EOF
}

write_fixture "$DEMO_DIR"

if [[ "$FIXTURE_ONLY" -eq 1 ]]; then
  printf '%s\n' "$DEMO_DIR"
  exit 0
fi

if ! command -v tmux >/dev/null 2>&1; then
  echo "setup-demo-tmux.sh: tmux is required for the split-screen demo" >&2
  exit 2
fi

if tmux has-session -t "=$SESSION" 2>/dev/null; then
  tmux kill-session -t "=$SESSION"
fi

WINDOW="split"
tmux new-session -d -s "$SESSION" -n "$WINDOW" -c "$REPO_ROOT" "bash"
tmux split-window -h -t "$SESSION:$WINDOW" -c "$REPO_ROOT" "bash"
tmux select-layout -t "$SESSION:$WINDOW" even-horizontal >/dev/null
tmux set-option -t "$SESSION" pane-border-status top >/dev/null
tmux set-option -t "$SESSION" pane-border-format ' #{pane_title} ' >/dev/null
tmux select-pane -t "$SESSION:$WINDOW.0" -T "CONTROL: replay-without.sh (manual)"
tmux select-pane -t "$SESSION:$WINDOW.1" -T "TREATMENT: topocheck --brief"
sleep 0.2

Q_DIR="$(printf '%q' "$DEMO_DIR")"

# The left pane is primed for the VHS tape to trigger replay-without.sh after
# Show; the right pane is selected and ready for topocheck commands.
tmux send-keys -t "$SESSION:$WINDOW.0" "export TOPOCHECK_DEMO_DIR=$Q_DIR" Enter
tmux send-keys -t "$SESSION:$WINDOW.1" "export TOPOCHECK_DEMO_DIR=$Q_DIR" Enter
tmux send-keys -t "$SESSION:$WINDOW.1" "clear" Enter

tmux select-pane -t "$SESSION:$WINDOW.1"

printf 'tmux session ready: %s\n' "$SESSION"
printf 'fixture directory: %s\n' "$DEMO_DIR"
printf 'attach with: tmux attach-session -t %s\n' "$SESSION"
