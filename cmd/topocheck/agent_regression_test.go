package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMCPCLI_ContainmentAndParseErrorsReturnIsErrorTrue(t *testing.T) {
	// 1. Broken YAML in check_topology -> must return isError: true
	brokenDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(brokenDir, "compose.yaml"), []byte("services:\n  api:\n    ports: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Parent traversal env & compose paths -> must return isError: true with 0 canary leaks
	outer := t.TempDir()
	repo := filepath.Join(outer, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	canary := "sk-" + "mcp_escape_canary_1122334455"
	outsideEnv := filepath.Join(outer, "secret.env")
	if err := os.WriteFile(outsideEnv, []byte("SECRET="+canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideCompose := filepath.Join(outer, "outside.yaml")
	if err := os.WriteFile(outsideCompose, []byte("services:\n  x:\n    image: alpine\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Normal missing-key blocker -> must return isError: false with ok=false JSON
	blockerDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(blockerDir, ".env.example"), []byte("REQUIRED_API_KEY=CHANGE_ME\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blockerDir, "main.go"), []byte("package main\nimport \"os\"\nfunc main(){ _ = os.Getenv(\"REQUIRED_API_KEY\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	req := func(id int, tool string, args map[string]interface{}) string {
		b, _ := json.Marshal(map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params": map[string]interface{}{
				"name":      tool,
				"arguments": args,
			},
		})
		return string(b)
	}

	linesIn := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		req(2, "check_topology", map[string]interface{}{"dir": brokenDir}),
		req(3, "inspect_env_parity", map[string]interface{}{"dir": repo, "env": "../secret.env"}),
		req(4, "inspect_env_parity", map[string]interface{}{"dir": blockerDir}),
		req(6, "check_topology", map[string]interface{}{"dir": repo, "files": []string{"../outside.yaml"}}),
	}

	expectSymlinkID := 0
	if runtime.GOOS != "windows" {
		symRepo := filepath.Join(outer, "symrepo")
		if err := os.MkdirAll(symRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideEnv, filepath.Join(symRepo, ".env")); err != nil {
			t.Fatal(err)
		}
		expectSymlinkID = 5
		linesIn = append(linesIn, req(expectSymlinkID, "inspect_env_parity", map[string]interface{}{"dir": symRepo}))
	}

	code, stdout, stderr := runCLIWithStdin(t, strings.Join(linesIn, "\n")+"\n", nil, "mcp")
	if code != 0 {
		t.Fatalf("topocheck mcp exited %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, canary) {
		t.Fatal("SECURITY VIOLATION: MCP error path leaked secret canary")
	}

	outLines := strings.Split(strings.TrimSpace(stdout), "\n")
	byID := make(map[int]map[string]interface{})
	for _, ln := range outLines {
		var resp map[string]interface{}
		if err := json.Unmarshal([]byte(ln), &resp); err != nil {
			t.Fatalf("invalid JSON-RPC response %q: %v", ln, err)
		}
		if idf, ok := resp["id"].(float64); ok {
			byID[int(idf)] = resp
		}
	}

	checkIsError := func(id int, wantErr bool) string {
		resp, ok := byID[id]
		if !ok {
			t.Fatalf("missing JSON-RPC response id=%d in:\n%s", id, stdout)
		}
		res, ok := resp["result"].(map[string]interface{})
		if !ok {
			t.Fatalf("id=%d missing result: %v", id, resp)
		}
		gotErr, _ := res["isError"].(bool)
		if gotErr != wantErr {
			t.Fatalf("id=%d isError=%v, want %v; resp=%v", id, gotErr, wantErr, resp)
		}
		content, _ := res["content"].([]interface{})
		if len(content) != 1 {
			t.Fatalf("id=%d expected 1 content item, got %v", id, content)
		}
		item, _ := content[0].(map[string]interface{})
		txt, _ := item["text"].(string)
		return txt
	}

	checkIsError(2, true)
	checkIsError(3, true)
	blockerTxt := checkIsError(4, false)
	if !strings.Contains(blockerTxt, `"ok":false`) || !strings.Contains(blockerTxt, "ENV_KEY_MISSING_IN_ENV") {
		t.Fatalf("id=4 blocker payload mismatch: %s", blockerTxt)
	}
	checkIsError(6, true)
	if expectSymlinkID != 0 {
		checkIsError(expectSymlinkID, true)
	}
}

func TestHooks_Blueprint42ExactCompliance(t *testing.T) {
	hookDir := filepath.Join("..", "..", "hooks")

	// 1. portable.hooks.json: Agent Plugins 1.1 exact schema
	pb, err := os.ReadFile(filepath.Join(hookDir, "portable.hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pObj map[string]interface{}
	if err := json.Unmarshal(pb, &pObj); err != nil {
		t.Fatal(err)
	}
	if len(pObj) != 2 || pObj["$schema"] != "https://agent-plugins.org/schemas/1.1.0/hooks.schema.json" {
		t.Fatalf("portable.hooks.json $schema/keys mismatch: %v", pObj)
	}
	pHooks, _ := pObj["hooks"].(map[string]interface{})
	pSS, _ := pHooks["SessionStart"].([]interface{})
	if len(pSS) != 1 {
		t.Fatalf("portable.hooks.json SessionStart expected 1 entry, got %v", pSS)
	}
	pItem, _ := pSS[0].(map[string]interface{})
	pArgs, _ := pItem["args"].([]interface{})
	if pItem["command"] != "topocheck" || len(pArgs) != 2 || pArgs[0] != "hook" || pArgs[1] != "portable" {
		t.Fatalf("portable.hooks.json SessionStart item must be {command: topocheck, args: [hook, portable]}, got %v", pItem)
	}

	// 2. copilot.json: bash + powershell + timeoutSec: 5
	cb, err := os.ReadFile(filepath.Join(hookDir, "copilot.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cObj map[string]interface{}
	if err := json.Unmarshal(cb, &cObj); err != nil {
		t.Fatal(err)
	}
	cHooks, _ := cObj["hooks"].(map[string]interface{})
	cSS, _ := cHooks["sessionStart"].([]interface{})
	if len(cSS) != 1 {
		t.Fatalf("copilot.json sessionStart expected 1 entry, got %v", cSS)
	}
	cItem, _ := cSS[0].(map[string]interface{})
	if cItem["type"] != "command" || cItem["bash"] != "topocheck hook copilot" ||
		cItem["powershell"] != "topocheck.exe hook copilot" || cItem["timeoutSec"] != float64(5) {
		t.Fatalf("copilot.json must use bash/powershell/timeoutSec:5, got %v", cItem)
	}

	// 3. claude.json & codex.json: matcher startup|resume, timeout: 5
	for _, h := range []string{"claude", "codex"} {
		b, err := os.ReadFile(filepath.Join(hookDir, h+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]interface{}
		if err := json.Unmarshal(b, &obj); err != nil {
			t.Fatal(err)
		}
		hs, _ := obj["hooks"].(map[string]interface{})
		ss, _ := hs["SessionStart"].([]interface{})
		if len(ss) != 1 {
			t.Fatalf("%s.json expected 1 SessionStart group", h)
		}
		grp, _ := ss[0].(map[string]interface{})
		if grp["matcher"] != "startup|resume" {
			t.Fatalf("%s.json matcher = %v, want startup|resume", h, grp["matcher"])
		}
		inner, _ := grp["hooks"].([]interface{})
		if len(inner) != 1 {
			t.Fatalf("%s.json expected 1 command hook", h)
		}
		cmdObj, _ := inner[0].(map[string]interface{})
		if cmdObj["command"] != "topocheck hook "+h || cmdObj["timeout"] != float64(5) {
			t.Fatalf("%s.json command/timeout mismatch: %v", h, cmdObj)
		}
	}

	// 4. cursor.json: version 1, minimal command entry
	curB, err := os.ReadFile(filepath.Join(hookDir, "cursor.json"))
	if err != nil {
		t.Fatal(err)
	}
	var curObj map[string]interface{}
	if err := json.Unmarshal(curB, &curObj); err != nil {
		t.Fatal(err)
	}
	curHooks, _ := curObj["hooks"].(map[string]interface{})
	curSS, _ := curHooks["sessionStart"].([]interface{})
	if len(curSS) != 1 {
		t.Fatalf("cursor.json sessionStart expected 1 entry")
	}
	curItem, _ := curSS[0].(map[string]interface{})
	if len(curItem) != 1 || curItem["command"] != "topocheck hook cursor" {
		t.Fatalf("cursor.json entry must be minimal {command: topocheck hook cursor}, got %v", curItem)
	}

	// 5. opencode/index.ts: OpenCode 2.0 Plugin.define({ id, async setup(ctx) { ... ctx.session.hook("context", ...) } })
	ocB, err := os.ReadFile(filepath.Join(hookDir, "opencode", "index.ts"))
	if err != nil {
		t.Fatal(err)
	}
	ocText := string(ocB)
	for _, req := range []string{
		`from "@opencode/plugin"`,
		`Plugin.define({`,
		`id: "topocheck"`,
		`async setup(ctx)`,
		`ctx.location.directory`,
		`ctx.session.hook("context"`,
		`event.system.push`,
		`timeout: 3000`,
	} {
		if !strings.Contains(ocText, req) {
			t.Fatalf("hooks/opencode/index.ts missing OpenCode 2.0 API token %q", req)
		}
	}

	// 6. AGENTS.snippet.md exact 1-line directive
	snipB, err := os.ReadFile(filepath.Join(hookDir, "AGENTS.snippet.md"))
	if err != nil {
		t.Fatal(err)
	}
	wantSnip := "Run `topocheck --json` (read-only, key-names only) before starting Compose or debugging env, port, mount, or worktree errors."
	if strings.TrimSpace(string(snipB)) != wantSnip {
		t.Fatalf("hooks/AGENTS.snippet.md mismatch:\ngot:  %q\nwant: %q", strings.TrimSpace(string(snipB)), wantSnip)
	}

	// 7. hermes.yaml MCP server snippet
	hB, err := os.ReadFile(filepath.Join(hookDir, "hermes.yaml"))
	if err != nil {
		t.Fatalf("missing hooks/hermes.yaml: %v", err)
	}
	hText := string(hB)
	for _, req := range []string{"mcp_servers:", "topocheck:", `command: "topocheck"`, `args: ["mcp"]`, "timeout: 15"} {
		if !strings.Contains(hText, req) {
			t.Fatalf("hooks/hermes.yaml missing %q", req)
		}
	}
}

func TestSkill_Blueprint41ExactSectionsAndHygiene(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "skills", "topocheck", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := normalizeLineEndings(string(raw))
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > 80 {
		t.Fatalf("SKILL.md should match Blueprint ~64-line compact skill (<=80 lines), got %d lines", len(lines))
	}
	endFM := strings.Index(text[4:], "\n---\n")
	if endFM < 0 {
		t.Fatal("SKILL.md missing frontmatter delimiter")
	}
	fm := text[4 : 4+endFM]
	body := text[4+endFM+5:]

	for _, req := range []string{"Never use for", "Zero network access."} {
		if !strings.Contains(fm, req) {
			t.Fatalf("SKILL.md frontmatter missing Blueprint §4.1 requirement %q", req)
		}
	}
	for _, req := range []string{
		"## When to Run",
		"## When NOT to Run",
		"## Standard Workflow",
		"## Interpreting Exit Codes",
		"## Acting on Key Finding Codes",
		"## Guardrails",
		"BIND_MOUNT_WORKTREE_MISMATCH",
		"ENV_KEY_MISSING_IN_WORKTREE",
		"ENV_KEY_UNDOCUMENTED",
		"COMPOSE_PROJECT_COLLISION",
		"PORT_COLLISION",
		"COMPOSE_ENV_VS_ENVFILE_GAP",
		"DESKTOP_VM_SCOPE",
		"COVERAGE_GAP",
	} {
		if !strings.Contains(body, req) {
			t.Fatalf("SKILL.md body missing Blueprint §4.1 section/ID %q", req)
		}
	}
}
