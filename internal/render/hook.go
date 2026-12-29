package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

var ErrUnknownHarness = errors.New("unknown hook harness")

const maxHookInputBytes = 64 << 10

// ParseHookCWD reads up to 64 KiB of JSON from r and returns the trimmed
// "cwd" field when present, or "" when missing, malformed, or oversized.
func ParseHookCWD(r io.Reader) string {
	if r == nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(r, maxHookInputBytes+1))
	if err != nil {
		clear(data)
		return ""
	}
	defer clear(data)
	if len(data) > maxHookInputBytes {
		return ""
	}
	var payload struct {
		CWD string `json:"cwd"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.CWD)
}

// HasBlockers reports whether any finding in rep has blocker severity.
func HasBlockers(rep Report) bool {
	for i := range rep.F {
		if rep.F[i].S == "B" {
			return true
		}
	}
	return false
}

type hookSpecificOutput struct {
	HookEventName     string `json:"hookEventName"`
	AdditionalContext string `json:"additionalContext"`
}

type hookEnvelope struct {
	HookSpecificOutput *hookSpecificOutput `json:"hookSpecificOutput,omitempty"`
	AdditionalContext  string              `json:"additional_context,omitempty"`
}

// RenderHook renders the harness-specific SessionStart envelope when rep has
// blocker findings. It validates harness first, emits zero bytes when healthy,
// and wipes rejected buffers when the tripwire triggers.
func RenderHook(harness string, rep Report) ([]byte, error) {
	h := strings.ToLower(strings.TrimSpace(harness))
	switch h {
	case "claude", "codex", "copilot", "cursor", "portable":
	default:
		return nil, ErrUnknownHarness
	}

	if !HasBlockers(rep) {
		return nil, nil
	}

	encoded, err := EncodeJSON(rep)
	if err != nil {
		clear(encoded)
		return nil, err
	}
	defer clear(encoded)

	compact := strings.TrimSpace(string(encoded))
	msg := "topocheck BLOCKERS detected: " + compact

	var env hookEnvelope
	switch h {
	case "claude", "codex", "portable":
		env.HookSpecificOutput = &hookSpecificOutput{
			HookEventName:     "SessionStart",
			AdditionalContext: msg,
		}
	case "copilot":
		env.HookSpecificOutput = &hookSpecificOutput{
			HookEventName:     "sessionStart",
			AdditionalContext: msg,
		}
	case "cursor":
		env.AdditionalContext = msg
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil {
		clear(buf.Bytes())
		return nil, err
	}
	out := buf.Bytes()
	if err := CheckTripwire(out); err != nil {
		clear(out)
		clear(buf.Bytes())
		return nil, err
	}
	return out, nil
}
