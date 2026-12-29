package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/correlate"
	"github.com/vibhavs015-droid/topocheck/internal/mcp"
	"github.com/vibhavs015-droid/topocheck/internal/render"
)

type fakeHandler struct {
	topoRep   render.Report
	topoErr   error
	parityRep render.Report
	parityErr error
	lastTopo  mcp.CheckTopologyArgs
	lastEnv   mcp.InspectEnvParityArgs
}

func (f *fakeHandler) CheckTopology(_ context.Context, args mcp.CheckTopologyArgs) (render.Report, error) {
	f.lastTopo = args
	return f.topoRep, f.topoErr
}

func (f *fakeHandler) InspectEnvParity(_ context.Context, args mcp.InspectEnvParityArgs) (render.Report, error) {
	f.lastEnv = args
	return f.parityRep, f.parityErr
}

func TestToolsListSchemaAndTokenCeiling(t *testing.T) {
	raw := mcp.ToolsListJSON()
	if len(raw) == 0 {
		t.Fatal("ToolsListJSON returned empty slice")
	}
	tokens := int(math.Ceil(float64(len(raw)) / 3.5))
	if tokens > 320 {
		t.Fatalf("tools/list schema exceeded 320-token ceiling: %d tokens (%d bytes): %s", tokens, len(raw), string(raw))
	}

	var parsed struct {
		Tools []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			InputSchema struct {
				Type                 string                 `json:"type"`
				Properties           map[string]interface{} `json:"properties"`
				AdditionalProperties *bool                  `json:"additionalProperties"`
			} `json:"inputSchema"`
			Annotations struct {
				ReadOnlyHint    *bool `json:"readOnlyHint"`
				DestructiveHint *bool `json:"destructiveHint"`
				IdempotentHint  *bool `json:"idempotentHint"`
				OpenWorldHint   *bool `json:"openWorldHint"`
			} `json:"annotations"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid ToolsListJSON: %v\n%s", err, string(raw))
	}
	if len(parsed.Tools) != 2 {
		t.Fatalf("expected exactly 2 MCP tools, got %d", len(parsed.Tools))
	}
	if parsed.Tools[0].Name != "check_topology" || parsed.Tools[1].Name != "inspect_env_parity" {
		t.Fatalf("unexpected tool names: %s, %s", parsed.Tools[0].Name, parsed.Tools[1].Name)
	}
	for _, tool := range parsed.Tools {
		if strings.Contains(tool.Description, "mcp__") {
			t.Fatalf("tool %s description must not reference sibling mcp__ tools", tool.Name)
		}
		if tool.InputSchema.AdditionalProperties == nil || *tool.InputSchema.AdditionalProperties {
			t.Fatalf("tool %s inputSchema must set additionalProperties: false", tool.Name)
		}
		a := tool.Annotations
		if a.ReadOnlyHint == nil || !*a.ReadOnlyHint ||
			a.DestructiveHint == nil || *a.DestructiveHint ||
			a.IdempotentHint == nil || !*a.IdempotentHint ||
			a.OpenWorldHint == nil || *a.OpenWorldHint {
			t.Fatalf("tool %s missing required MCP 2025-11-25 annotations: %+v", tool.Name, a)
		}
	}
}

func TestServer_FullStdioTranscriptAndZeroStructuredContent(t *testing.T) {
	fh := &fakeHandler{
		topoRep: render.Report{
			V:   1,
			OK:  false,
			MS:  31,
			Env: &render.EnvMeta{OS: "linux", Cov: "full"},
			F:   []correlate.Finding{{ID: "PORT_COLLISION", S: "B", Svc: "db", Port: 5432, Owner: "myapp-db-1"}},
		},
		parityRep: render.Report{
			V:   1,
			OK:  true,
			MS:  12,
			Env: &render.EnvMeta{OS: "linux", Cov: "env_worktree_only"},
		},
	}

	transcript := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check_topology","arguments":{"dir":"/repo","profiles":["dev"]}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"inspect_env_parity","arguments":{"dir":"/repo","env":".env","example":".env.example"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"check_topology","arguments":{"bogus":true}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	srv := mcp.NewServer(fh, "1.0.0-test")
	if err := srv.Serve(context.Background(), strings.NewReader(transcript), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 7 requests + 1 notification (notifications/initialized must produce NO output)
	if len(lines) != 7 {
		t.Fatalf("expected 7 responses (0 for notification), got %d:\n%s", len(lines), out.String())
	}

	// id=4: check_topology with blocker -> isError=false, plain text JSON, NO structuredContent
	var resp4 map[string]interface{}
	if err := json.Unmarshal([]byte(lines[3]), &resp4); err != nil {
		t.Fatal(err)
	}
	res4, ok := resp4["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("id=4 missing result: %s", lines[3])
	}
	if _, hasSC := res4["structuredContent"]; hasSC {
		t.Fatalf("id=4 MUST omit structuredContent: %s", lines[3])
	}
	if isErr, _ := res4["isError"].(bool); isErr {
		t.Fatalf("id=4 topology blocker must return isError:false: %s", lines[3])
	}
	content4, _ := res4["content"].([]interface{})
	if len(content4) != 1 {
		t.Fatalf("id=4 expected 1 content item, got %v", content4)
	}
	item0, _ := content4[0].(map[string]interface{})
	txt, _ := item0["text"].(string)
	if !strings.Contains(txt, "PORT_COLLISION") || !strings.Contains(txt, `"ok":false`) {
		t.Fatalf("id=4 content text mismatch: %s", txt)
	}
	if fh.lastTopo.Dir != "/repo" || len(fh.lastTopo.Profiles) != 1 || fh.lastTopo.Profiles[0] != "dev" {
		t.Fatalf("check_topology args not forwarded: %+v", fh.lastTopo)
	}
	if fh.lastEnv.Env != ".env" || fh.lastEnv.Example != ".env.example" {
		t.Fatalf("inspect_env_parity args not forwarded: %+v", fh.lastEnv)
	}

	// id=6 unknown tool & id=7 unknown arg -> isError=true
	for _, idx := range []int{5, 6} {
		var r map[string]interface{}
		if err := json.Unmarshal([]byte(lines[idx]), &r); err != nil {
			t.Fatal(err)
		}
		res, _ := r["result"].(map[string]interface{})
		if isErr, _ := res["isError"].(bool); !isErr {
			t.Fatalf("response[%d] expected isError:true, got %s", idx, lines[idx])
		}
	}
}

func TestServer_TripwireAndHandlerError(t *testing.T) {
	canary := "sk-" + "mcp_secret_canary_99887766"
	fh := &fakeHandler{
		topoRep: render.Report{
			V:   1,
			OK:  false,
			Env: &render.EnvMeta{OS: "linux", Cov: "full"},
			F:   []correlate.Finding{{ID: "ENV_SYNTAX_ERROR", S: "B", Msg: canary}},
		},
		parityErr: errors.New("path escapes root " + canary),
	}
	transcript := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_topology","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"inspect_env_parity","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	srv := mcp.NewServer(fh, "dev")
	if err := srv.Serve(context.Background(), strings.NewReader(transcript), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	if strings.Contains(out.String(), canary) {
		t.Fatal("SECURITY VIOLATION: MCP server leaked secret canary")
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 error responses, got %d:\n%s", len(lines), out.String())
	}
	for i, line := range lines {
		var r struct {
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil || !r.Result.IsError {
			t.Fatalf("line %d expected isError=true, got %s", i, line)
		}
	}
}
