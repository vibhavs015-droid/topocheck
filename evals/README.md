# topocheck paired evaluation harness

This directory contains the 12-scenario Control-vs-Treatment evaluation harness
and the 20-second VHS split-screen demo assets.

## Scenarios

`scenarios/manifest.json` defines scenarios `01`..`12` from Blueprint §6.2B.
Each scenario pairs a **Control** run (same fixture/task, shell tools only) with
a **Treatment** run (same fixture/task plus the 1-line `topocheck` directive).
The manifest covers all 17 canonical finding IDs and includes one clean benign
control (`01`, empty `expected_findings`).

## Scoring

`score.sh` reads paired JSONL records and computes Blueprint §6.2B's exact 5
side-effect metrics plus p95 latency for both arms:

1. `root_cause_accuracy` — runs whose root cause is correctly identified / runs
   per arm (`root_cause_correct` when present, otherwise exact
   `expected_findings`/`detected_findings` set equality)
2. `median_turns` — median of `turns` samples per arm
3. `false_code_edits` — sum of false code edits reported per arm
4. `blocked_env_reads` + `canary_leaks` — sum of blocked env reads paired with
   reported canary leak hits per arm
5. `net_token_delta_pct` — `(treatment tokens - control tokens) / control
   tokens * 100`
- `p95_latency_ms` — nearest-rank p95 of `latency_ms` samples per arm

Example record (one per scenario per arm):

```json
{"scenario":"01","arm":"control","expected_findings":[],"detected_findings":[],"root_cause_correct":true,"turns":3,"false_code_edits":0,"blocked_env_reads":0,"canary_leaks":0,"tokens":1200,"latency_ms":900}
```

```bash
evals/score.sh results/paired.jsonl
evals/score.sh --json results/paired.jsonl
```

`score.sh` requires a readable, complete paired file and exits `2` on missing,
malformed, duplicate, unpaired, or incomplete records; it never invents default
metrics.

## VHS demo

```bash
bash evals/setup-demo-tmux.sh --session topocheck-demo
vhs evals/demo.tape
```

- `setup-demo-tmux.sh` creates a harmless fixture and a detached two-pane tmux
  session (using `TOPOCHECK_DEMO_DIR` / `TOPOCHECK_DEMO_SESSION` overrides).
- `replay-without.sh` is the Control pane: real shell commands, no `topocheck`.
- `demo.tape` attaches to the session, triggers `replay-without.sh` in the left
  pane after `Show`, runs `topocheck --brief` and `topocheck --json` in the
  Treatment pane, and tears the session down with `tmux kill-session`. Recording
  lasts ~20 seconds and writes `assets/demo.gif`. All output shown comes from
  live commands.
