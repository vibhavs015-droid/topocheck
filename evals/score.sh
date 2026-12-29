#!/usr/bin/env bash
# Score paired Control-vs-Treatment evaluation runs for topocheck.
# Computes Blueprint §6.2B's exact 5 side-effect metrics plus p95 latency
# strictly from supplied JSONL records. If input is missing, malformed,
# unpaired, or incomplete, the script exits 2 without printing fabricated or
# default numbers.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: evals/score.sh [--json] [--input] <results.jsonl>

Reads paired evaluation records, one JSON object per line:
  {
    "scenario": "01",
    "arm": "control" | "treatment",
    "expected_findings": ["..."],
    "detected_findings": ["..."],
    "root_cause_correct": true,
    "turns": 4,
    "false_code_edits": 0,
    "blocked_env_reads": 0,
    "canary_leaks": 0,
    "tokens": 0,
    "latency_ms": 0
  }

"root_cause_correct" is optional; when omitted, a run is correct iff its
detected_findings set exactly equals expected_findings.

Every scenario must appear exactly once per arm. Blueprint §6.2B metrics:
  1. root_cause_accuracy   runs with correct root cause / runs per arm
  2. median_turns          median of turns samples per arm
  3. false_code_edits      sum of false code edits reported per arm
  4. blocked_env_reads     sum of blocked env reads (paired with canary_leaks)
     canary_leaks          sum of reported canary leak hits per arm
  5. net_token_delta_pct   (treatment tokens - control tokens) / control tokens * 100
  +  p95_latency_ms        nearest-rank 95th percentile latency per arm

Options:
  --json           Emit machine-readable JSON instead of a text table
  --input <file>   Input JSONL path (also accepted as the positional argument)
  -h, --help       Show this help

Pipes or other shell invocations of score.sh still require a readable file path.
EOF
}

INPUT=""
FORMAT="table"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json)
      FORMAT="json"
      shift
      ;;
    --input|-i)
      if [[ $# -lt 2 ]]; then
        echo "score.sh: --input requires a path" >&2
        exit 2
      fi
      if [[ -n "$INPUT" ]]; then
        echo "score.sh: input path provided more than once" >&2
        exit 2
      fi
      INPUT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      if [[ $# -gt 0 ]]; then
        if [[ -n "$INPUT" || $# -gt 1 ]]; then
          echo "score.sh: expected exactly one input path" >&2
          exit 2
        fi
        INPUT="$1"
        shift
      fi
      break
      ;;
    -*)
      echo "score.sh: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [[ -n "$INPUT" ]]; then
        echo "score.sh: expected exactly one input path" >&2
        exit 2
      fi
      INPUT="$1"
      shift
      ;;
  esac
done

if [[ -z "$INPUT" ]]; then
  echo "score.sh: missing results JSONL path (no metrics can be computed)" >&2
  usage >&2
  exit 2
fi

if [[ ! -f "$INPUT" || ! -r "$INPUT" ]]; then
  echo "score.sh: results file is not readable: $INPUT" >&2
  exit 2
fi

awk -v format="$FORMAT" -v source="$INPUT" '
function trim(s) {
  gsub(/^[ \t\r]+|[ \t\r]+$/, "", s)
  return s
}

function get_string(line, key,    pat, s) {
  pat = "\"" key "\"[ \t]*:[ \t]*\"([^\"]*)\""
  if (!match(line, pat)) return "\001MISSING\001"
  s = substr(line, RSTART, RLENGTH)
  sub(/^[^:]*:[ \t]*"/, "", s)
  sub(/"$/, "", s)
  return s
}

function get_number(line, key,    pat, s) {
  pat = "\"" key "\"[ \t]*:[ \t]*-?[0-9]+(\\.[0-9]+)?"
  if (!match(line, pat)) return "__MISSING__"
  s = substr(line, RSTART, RLENGTH)
  sub(/^.*:[ \t]*/, "", s)
  return s
}

function get_bool(line, key,    pat, s) {
  pat = "\"" key "\"[ \t]*:[ \t]*(true|false|0|1|\"true\"|\"false\"|\"0\"|\"1\")"
  if (!match(line, pat)) return "__MISSING__"
  s = substr(line, RSTART, RLENGTH)
  sub(/^.*:[ \t]*/, "", s)
  gsub(/"/, "", s)
  if (s == "true" || s == "1") return "1"
  return "0"
}

# Parses a flat JSON string array into out[]; returns element count or -1.
function get_array(line, key, out,    pat, rest, endp, body, n, i, m, parts, tok) {
  split("", out)
  pat = "\"" key "\"[ \t]*:[ \t]*\\["
  if (!match(line, pat)) return -1
  rest = substr(line, RSTART + RLENGTH)
  endp = index(rest, "]")
  if (endp == 0) return -1
  body = trim(substr(rest, 1, endp - 1))
  if (body == "") return 0
  m = split(body, parts, ",")
  n = 0
  for (i = 1; i <= m; i++) {
    tok = trim(parts[i])
    if (tok ~ /^".*"$/) {
      tok = substr(tok, 2, length(tok) - 2)
    } else {
      return -1
    }
    if (tok == "") return -1
    if (!(tok in out)) {
      out[tok] = 1
      n++
    }
  }
  return n
}

function fail(msg) {
  print "score.sh: " msg > "/dev/stderr"
  failed = 1
  exit 2
}

function sort_array(arr, n,    i, j, tmp) {
  for (i = 1; i <= n; i++) {
    tmp = arr[i]
    j = i - 1
    while (j >= 1 && arr[j] > tmp) {
      arr[j + 1] = arr[j]
      j--
    }
    arr[j + 1] = tmp
  }
}

function median(arr, n,    lo, hi) {
  sort_array(arr, n)
  if (n % 2 == 1) {
    return arr[(n + 1) / 2]
  }
  lo = n / 2
  hi = lo + 1
  return (arr[lo] + arr[hi]) / 2
}

function p95(arr, n,    rank) {
  sort_array(arr, n)
  rank = int((95 * n + 99) / 100)
  if (rank < 1) rank = 1
  if (rank > n) rank = n
  return arr[rank]
}

BEGIN {
  failed = 0
  line_no = 0
  record_count = 0
  scenario_count = 0
  control_runs = 0
  treatment_runs = 0
  for (a = 1; a <= 2; a++) {
    root_ok[a] = 0
    false_edits[a] = 0
    blocked_reads[a] = 0
    leaks[a] = 0
    token_total[a] = 0
    runs[a] = 0
    turns_n[a] = 0
    latency_n[a] = 0
  }
}

/^[ \t]*$/ {
  next
}

{
  line_no++
  line = trim($0)
  if (substr(line, 1, 1) != "{" || substr(line, length(line), 1) != "}") {
    fail("line " line_no ": expected one JSON object")
  }

  arm = get_string(line, "arm")
  if (arm != "control" && arm != "treatment") {
    fail("line " line_no ": arm must be \"control\" or \"treatment\"")
  }
  a = (arm == "control" ? 1 : 2)

  scenario = get_string(line, "scenario")
  if (scenario == "" || scenario == "\001MISSING\001") {
    fail("line " line_no ": missing scenario")
  }

  turns = get_number(line, "turns")
  false_edits_val = get_number(line, "false_code_edits")
  blocked_reads_val = get_number(line, "blocked_env_reads")
  canary_leaks = get_number(line, "canary_leaks")
  token_val = get_number(line, "tokens")
  latency = get_number(line, "latency_ms")
  if (turns == "__MISSING__" || false_edits_val == "__MISSING__" ||
      blocked_reads_val == "__MISSING__" || canary_leaks == "__MISSING__" ||
      token_val == "__MISSING__" || latency == "__MISSING__") {
    fail("line " line_no ": missing one of turns, false_code_edits, blocked_env_reads, canary_leaks, tokens, latency_ms")
  }
  if (turns < 0 || false_edits_val < 0 || blocked_reads_val < 0 ||
      canary_leaks < 0 || token_val < 0 || latency < 0) {
    fail("line " line_no ": turns, false_code_edits, blocked_env_reads, canary_leaks, tokens, and latency_ms must be non-negative")
  }
  if (turns != int(turns) || false_edits_val != int(false_edits_val) ||
      blocked_reads_val != int(blocked_reads_val) ||
      canary_leaks != int(canary_leaks) || token_val != int(token_val)) {
    fail("line " line_no ": turns, false_code_edits, blocked_env_reads, canary_leaks, and tokens must be integers")
  }

  n_expected = get_array(line, "expected_findings", expected_set)
  n_detected = get_array(line, "detected_findings", detected_set)
  if (n_expected < 0) fail("line " line_no ": expected_findings must be a string array")
  if (n_detected < 0) fail("line " line_no ": detected_findings must be a string array")

  root_val = get_bool(line, "root_cause_correct")
  if (root_val == "__MISSING__") root_val = get_bool(line, "root_cause_identified")
  if (root_val == "__MISSING__") {
    root_val = "1"
    if (n_expected != n_detected) {
      root_val = "0"
    } else {
      for (rk in expected_set) {
        if (!(rk in detected_set)) root_val = "0"
      }
    }
  }

  pair_key = arm SUBSEP scenario
  if (pair_key in seen_arm_scenario) {
    fail("line " line_no ": duplicate " arm " record for scenario " scenario)
  }
  seen_arm_scenario[pair_key] = 1

  if (!(scenario in seen_scenario)) {
    seen_scenario[scenario] = 1
    scenario_order[++scenario_count] = scenario
  }

  runs[a]++
  if (arm == "control") control_runs++; else treatment_runs++

  root_ok[a] += root_val
  turns_samples[a, ++turns_n[a]] = turns
  false_edits[a] += false_edits_val
  blocked_reads[a] += blocked_reads_val
  leaks[a] += canary_leaks
  token_total[a] += token_val
  latencies[a, ++latency_n[a]] = latency
  record_count++
}

END {
  if (failed) exit 2
  if (record_count == 0) {
    print "score.sh: no evaluation records found in " source > "/dev/stderr"
    exit 2
  }
  if (control_runs == 0 || treatment_runs == 0) {
    print "score.sh: paired control and treatment records are both required" > "/dev/stderr"
    exit 2
  }
  for (i = 1; i <= scenario_count; i++) {
    sc = scenario_order[i]
    if (!(("control" SUBSEP sc) in seen_arm_scenario) ||
        !(("treatment" SUBSEP sc) in seen_arm_scenario)) {
      print "score.sh: scenario " sc " is not paired across both arms" > "/dev/stderr"
      exit 2
    }
  }

  for (a = 1; a <= 2; a++) {
    arm = (a == 1 ? "control" : "treatment")
    root_num[a] = sprintf("%.4f", root_ok[a] / runs[a])

    n_t = turns_n[a]
    for (j = 1; j <= n_t; j++) turn_samples[j] = turns_samples[a, j]
    median_num[a] = sprintf("%.2f", median(turn_samples, n_t))

    n_samp = latency_n[a]
    for (j = 1; j <= n_samp; j++) samples[j] = latencies[a, j]
    p95_num[a] = sprintf("%.2f", p95(samples, n_samp))
  }

  if (token_total[1] > 0) {
    delta_pct = (token_total[2] - token_total[1]) / token_total[1] * 100
    delta_num = sprintf("%.2f", delta_pct)
    delta_json = delta_num
  } else if (token_total[2] == 0) {
    delta_num = "0.00"
    delta_json = delta_num
  } else {
    delta_num = "n/a"
    delta_json = "null"
  }

  if (format == "json") {
    printf "{\"source\":\"%s\",\"scenarios\":%d,\"net_token_delta_pct\":%s,\"arms\":{", source, scenario_count, delta_json
    for (a = 1; a <= 2; a++) {
      arm = (a == 1 ? "control" : "treatment")
      if (a == 2) printf ","
      printf "\"%s\":{", arm
      printf "\"runs\":%d,", runs[a]
      printf "\"root_cause_accuracy\":%s,", root_num[a]
      printf "\"median_turns\":%s,", median_num[a]
      printf "\"false_code_edits\":%d,", false_edits[a]
      printf "\"blocked_env_reads\":%d,", blocked_reads[a]
      printf "\"canary_leaks\":%d,", leaks[a]
      if (a == 1) printf "\"net_token_delta_pct\":0.00,";
      else printf "\"net_token_delta_pct\":%s,", delta_json
      printf "\"p95_latency_ms\":%s", p95_num[a]
      printf "}"
    }
    printf "}}\n"
    exit 0
  }

  delta_display = (delta_num == "n/a" ? "n/a" : delta_num "%")

  print "topocheck paired eval scorecard"
  print "source: " source
  print "scenarios: " scenario_count " (control=" control_runs ", treatment=" treatment_runs ")"
  print ""
  printf "%-24s %14s %14s\n", "metric", "control", "treatment"
  printf "%-24s %14s %14s\n", "root_cause_accuracy", root_num[1], root_num[2]
  printf "%-24s %14s %14s\n", "median_turns", median_num[1], median_num[2]
  printf "%-24s %14d %14d\n", "false_code_edits", false_edits[1], false_edits[2]
  printf "%-24s %14d %14d\n", "blocked_env_reads", blocked_reads[1], blocked_reads[2]
  printf "%-24s %14d %14d\n", "canary_leaks", leaks[1], leaks[2]
  printf "%-24s %14s %14s\n", "net_token_delta_pct", "0.00%", delta_display
  printf "%-24s %14s %14s\n", "p95_latency_ms", p95_num[1] " ms", p95_num[2] " ms"
  print ""
  print "All values computed from the supplied records; no defaults or fabricated metrics."
}
' "$INPUT"
