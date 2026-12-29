Output assets/demo.gif

Require tmux
Require topocheck

Set Shell bash
Set FontFamily "JetBrains Mono"
Set FontSize 14
Set Width 1440
Set Height 820
Set Padding 20
Set TypingSpeed 25ms
Set Theme "Catppuccin Mocha"

# 20-second split-screen demo:
#   left pane  = CONTROL: manual shell-only replay (triggered after Show)
#   right pane = TREATMENT: topocheck --brief / --json against the same fixture
# The tape runs live commands and sleeps between steps; it does not embed
# synthetic latency, token, or accuracy numbers.

Hide
Type "bash evals/setup-demo-tmux.sh --session topocheck-demo"
Enter
Sleep 1s
Show

# Trigger the Control replay in the left pane only after Show so the recording
# captures the full manual diagnosis alongside the Treatment pane.
Type "tmux send-keys -t topocheck-demo:split.0 'bash evals/replay-without.sh --delay 0.8' Enter"
Enter
Sleep 0.5s
Type "tmux attach-session -t topocheck-demo"
Enter
Sleep 1s

Sleep 1s
Type "topocheck --brief --no-docker --no-ports --dir \"$TOPOCHECK_DEMO_DIR\""
Enter
Sleep 5s

Type "topocheck --json --no-docker --no-ports --dir \"$TOPOCHECK_DEMO_DIR\""
Enter
Sleep 5s

Sleep 4s

Hide
Type "tmux kill-session -t topocheck-demo"
Enter
Sleep 1s
