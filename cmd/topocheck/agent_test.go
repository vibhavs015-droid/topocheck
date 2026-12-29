package main_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runCLIWithStdin(t *testing.T, stdin string, extraEnv []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(testBinPath, args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	cmd.Stdin = strings.NewReader(stdin)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec error: %v", err)
		}
	}
	return code, outBuf.String(), errBuf.String()
}

func TestHookCLI_SilentOnHealthyAndBlockerEnvelopes(t *testing.T) {
	// Clean repo -> 0 bytes stdout, exit 0 across all 5 harnesses
	cleanDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cleanDir, ".env"), []byte("APP_KEY=realval\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, ".env.example"), []byte("APP_KEY=CHANGE_ME\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "main.go"), []byte("package main\nimport \"os\"\nfunc main(){ _ = os.Getenv(\"APP_KEY\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stdinPayload, _ := json.Marshal(map[string]string{"cwd": cleanDir})
	for _, h := range []string{"claude", "codex", "copilot", "cursor", "portable"} {
		code, stdout, stderr := runCLIWithStdin(t, string(stdinPayload), nil, "hook", h)
		if code != 0 || stdout != "" {
			t.Fatalf("hook %s on healthy repo must exit 0 with 0 bytes stdout; got code=%d stdout=%q stderr=%q", h, code, stdout, stderr)
		}
	}

	// Unknown harness -> exit 2
	codeBad, _, _ := runCLIWithStdin(t, string(stdinPayload), nil, "hook", "bogus")
	if codeBad != 2 {
		t.Fatalf("unknown hook harness expected exit 2, got %d", codeBad)
	}

	// Fault repo (linked worktree missing .env) -> exit 0 + harness envelope + 0 canary bytes
	base := t.TempDir()
	mainDir := filepath.Join(base, "main")
	if err := os.MkdirAll(mainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, mainDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(mainDir, ".env.example"), []byte("JWT_SECRET=CHANGE_ME\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mainDir, "app.go"), []byte("package a\nimport \"os\"\nfunc f(){ _=os.Getenv(\"JWT_SECRET\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, mainDir, "add", ".env.example", "app.go")
	runGitCmd(t, mainDir, "-c", "user.name=t", "-c", "user.email=t@e.com", "commit", "-m", "init")

	canary := "ghp_" + "HookWorktreeCanary1234567890"
	if err := os.WriteFile(filepath.Join(mainDir, ".env"), []byte("JWT_SECRET="+canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wtDir := filepath.Join(base, "wt-auth")
	runGitCmd(t, mainDir, "worktree", "add", "-b", "auth", wtDir)

	wtStdin, _ := json.Marshal(map[string]string{"cwd": wtDir})
	codeC, outC, errC := runCLIWithStdin(t, string(wtStdin), nil, "hook", "claude")
	if codeC != 0 {
		t.Fatalf("hook claude on fault repo must exit 0 to inject context cleanly, got %d\nstdout=%s\nstderr=%s", codeC, outC, errC)
	}
	if strings.Contains(outC+errC, canary) {
		t.Fatal("SECURITY VIOLATION: hook claude leaked canary")
	}
	if !strings.Contains(outC, "hookSpecificOutput") || !strings.Contains(outC, "ENV_KEY_MISSING_IN_WORKTREE") {
		t.Fatalf("hook claude envelope mismatch: %s", outC)
	}

	codeCur, outCur, errCur := runCLIWithStdin(t, string(wtStdin), nil, "hook", "cursor")
	if codeCur != 0 || !strings.Contains(outCur, `"additional_context"`) || !strings.Contains(outCur, "ENV_KEY_MISSING_IN_WORKTREE") {
		t.Fatalf("hook cursor envelope mismatch: code=%d out=%s err=%s", codeCur, outCur, errCur)
	}
	if strings.Contains(outCur+errCur, canary) {
		t.Fatal("SECURITY VIOLATION: hook cursor leaked canary")
	}
}

func TestMCPCLI_EndToEndStdio(t *testing.T) {
	dir := t.TempDir()
	canary := "sk-" + "mcp_cli_canary_9988776655"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_SECRET="+canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("API_SECRET=CHANGE_ME\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nimport \"os\"\nfunc main(){ _ = os.Getenv(\"API_SECRET\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	callEnvArgs, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      "inspect_env_parity",
			"arguments": map[string]string{"dir": dir, "env": ".env", "example": ".env.example"},
		},
	})
	callTopoArgs, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      "check_topology",
			"arguments": map[string]string{"dir": dir},
		},
	})

	stdin := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		string(callEnvArgs),
		string(callTopoArgs),
	}, "\n") + "\n"

	code, stdout, stderr := runCLIWithStdin(t, stdin, nil, "mcp")
	if code != 0 {
		t.Fatalf("topocheck mcp exited %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, canary) {
		t.Fatal("SECURITY VIOLATION: topocheck mcp leaked secret canary")
	}
	if strings.Contains(stdout, "structuredContent") {
		t.Fatalf("topocheck mcp must omit structuredContent: %s", stdout)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses, got %d:\n%s", len(lines), stdout)
	}
	for idx := 2; idx <= 3; idx++ {
		var resp struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(lines[idx]), &resp); err != nil {
			t.Fatalf("invalid JSON-RPC response line %d: %v\n%s", idx, err, lines[idx])
		}
		if resp.Result.IsError {
			t.Fatalf("expected isError=false for clean MCP report, got %s", lines[idx])
		}
		if len(resp.Result.Content) == 0 {
			t.Fatalf("expected content[0].text in MCP result, got %s", lines[idx])
		}
		if !strings.Contains(resp.Result.Content[0].Text, `"ok":true`) {
			t.Fatalf("expected clean ok=true MCP report text: %s", resp.Result.Content[0].Text)
		}
	}
}

func TestSkill_SecurityAndSchemaCompliance(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	skillDir := filepath.Join(repoRoot, "skills", "topocheck")

	entries, err := os.ReadDir(skillDir)
	if err != nil {
		t.Fatalf("read skills/topocheck: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "SKILL.md" {
		t.Fatalf("skills/topocheck must contain ONLY SKILL.md, got %d entries", len(entries))
	}

	raw, err := os.ReadFile(filepath.Join(skillDir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := normalizeLineEndings(string(raw))
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > 150 {
		t.Fatalf("SKILL.md exceeds 150-line cap: %d lines", len(lines))
	}
	if !strings.HasPrefix(text, "---\n") {
		t.Fatal("SKILL.md must start with YAML frontmatter ---")
	}
	endFM := strings.Index(text[4:], "\n---\n")
	if endFM < 0 {
		t.Fatal("SKILL.md missing closing frontmatter ---")
	}
	fm := text[4 : 4+endFM]
	body := text[4+endFM+5:]

	for _, req := range []string{
		"name: topocheck",
		"license: MIT",
		"Bash(topocheck *)",
		"mcp__topocheck__check_topology",
		"mcp__topocheck__inspect_env_parity",
	} {
		if !strings.Contains(fm, req) {
			t.Fatalf("SKILL.md frontmatter missing %q", req)
		}
	}

	// Body scanner hygiene: zero mcp__, zero URLs, zero @latest, zero curl |, zero bidi/zero-width
	for _, banned := range []string{"mcp__", "http://", "https://", "@latest", "curl |", "\u200B", "\u202E", "\u2066"} {
		if strings.Contains(body, banned) {
			t.Fatalf("SKILL.md body contains scanner-forbidden token %q", banned)
		}
	}

	// Fenced code blocks: zero docker/rm/ssh/kubectl/sudo/eval/exec/.env
	inFence := false
	for _, ln := range strings.Split(body, "\n") {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "```") {
			inFence = !inFence
			continue
		}
		if !inFence {
			continue
		}
		lower := strings.ToLower(trim)
		for _, risky := range []string{"docker ", "rm ", "ssh ", "kubectl", "sudo ", "eval ", "exec ", ".env"} {
			if strings.Contains(lower, risky) {
				t.Fatalf("SKILL.md code block contains scanner-risky token %q in line %q", risky, ln)
			}
		}
	}
}

func TestHooks_TemplatesCompliance(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	hookDir := filepath.Join(repoRoot, "hooks")

	for _, name := range []string{"claude.json", "codex.json", "copilot.json", "cursor.json", "portable.hooks.json"} {
		b, err := os.ReadFile(filepath.Join(hookDir, name))
		if err != nil {
			t.Fatalf("missing hook template %s: %v", name, err)
		}
		var obj map[string]interface{}
		if err := json.Unmarshal(b, &obj); err != nil {
			t.Fatalf("invalid JSON in hooks/%s: %v", name, err)
		}
		switch name {
		case "claude.json":
			if strings.Contains(string(b), `"if"`) {
				t.Fatal("hooks/claude.json must not include \"if\" on SessionStart")
			}
		case "copilot.json", "cursor.json":
			if obj["version"] != float64(1) {
				t.Fatalf("hooks/%s must set version: 1", name)
			}
			hooksObj, _ := obj["hooks"].(map[string]interface{})
			if _, ok := hooksObj["sessionStart"]; !ok {
				t.Fatalf("hooks/%s must declare camelCase sessionStart", name)
			}
		case "portable.hooks.json":
			if len(obj) != 2 || obj["$schema"] == nil || obj["hooks"] == nil {
				t.Fatalf("hooks/portable.hooks.json must strictly contain only $schema and hooks, got keys: %v", obj)
			}
		}
	}

	ocBytes, err := os.ReadFile(filepath.Join(hookDir, "opencode", "index.ts"))
	if err != nil {
		t.Fatalf("missing hooks/opencode/index.ts: %v", err)
	}
	ocText := string(ocBytes)
	if strings.Contains(ocText, "@opencode-ai/plugin") || !strings.Contains(ocText, "@opencode/plugin") || !strings.Contains(ocText, "Plugin.define") {
		t.Fatal("hooks/opencode/index.ts must use OpenCode 2.0 @opencode/plugin and Plugin.define")
	}

	snipBytes, err := os.ReadFile(filepath.Join(hookDir, "AGENTS.snippet.md"))
	if err != nil {
		t.Fatalf("missing hooks/AGENTS.snippet.md: %v", err)
	}
	snip := strings.TrimSpace(string(snipBytes))
	if strings.Contains(snip, "\n") || len(snip) > 140 || !strings.Contains(snip, "topocheck --json") {
		t.Fatalf("hooks/AGENTS.snippet.md must be a single ~30-token line referencing topocheck --json, got %q (%d bytes)", snip, len(snip))
	}
}

// normalizeLineEndings canonicalizes CRLF and lone CR line endings read from
// repository text files so assertions are independent of checkout platform.
func normalizeLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}
