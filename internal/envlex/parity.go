package envlex

import (
	"path/filepath"
	"sort"
	"strings"
)

type ParityInput struct {
	WorktreeEnv      *LexResult
	LocalOverlay     *LexResult
	MainEnv          *LexResult
	ExampleEnv       *LexResult
	CodeKeys         map[string]bool
	CodeOptionalKeys map[string]bool
	HasDynamicEnv    bool
	IsLinkedWorktree bool
	WorktreeInclude  []string
	ShellKeys        map[string]bool // key names only from process env (satisfies ENV_KEY_MISSING_IN_ENV)
	AllowedCodeKeys  map[string]bool // ambient-allowlisted keys referenced in code (prevents false ENV_KEY_UNUSED)
}

type ParityFinding struct {
	ID       string
	Severity string
	Loc      string
	Keys     []string
	Msg      string
	Fix      string
}

func IsIgnoredDefaultEnvFile(name string) bool {
	base := filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	switch base {
	case ".env.test",
		".env.production",
		".env.test.local",
		".env.production.local",
		".env.staging",
		".env.ci":
		return true
	default:
		return false
	}
}

func CheckParity(in ParityInput) []ParityFinding {
	worktree := make(map[string]EnvEntry)
	mergeLexResult(worktree, in.WorktreeEnv)
	mergeLexResult(worktree, in.LocalOverlay)

	mainKeys := make(map[string]EnvEntry)
	mergeLexResult(mainKeys, in.MainEnv)

	exampleKeys := make(map[string]EnvEntry)
	mergeLexResult(exampleKeys, in.ExampleEnv)

	var findings []ParityFinding

	if in.IsLinkedWorktree {
		candidates := make(map[string]bool)
		for k := range mainKeys {
			candidates[k] = true
		}
		for k := range exampleKeys {
			candidates[k] = true
		}
		for k, on := range in.CodeKeys {
			if on && !in.CodeOptionalKeys[k] {
				candidates[k] = true
			}
		}
		var missing []string
		for k := range candidates {
			if _, ok := worktree[k]; !ok {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			findings = append(findings, ParityFinding{
				ID:       "ENV_KEY_MISSING_IN_WORKTREE",
				Severity: "B",
				Loc:      ".env",
				Keys:     missing,
				Msg:      "linked worktree .env is missing keys present in the main env, template, or required by code",
				Fix:      "add the missing keys to the worktree .env or .env.local",
			})
		}
	} else {
		var missing []string
		for k, on := range in.CodeKeys {
			if !on || in.CodeOptionalKeys[k] {
				continue
			}
			if in.ShellKeys[k] {
				continue
			}
			if in.ExampleEnv != nil {
				if _, documented := exampleKeys[k]; !documented {
					continue
				}
			}
			if _, ok := worktree[k]; !ok {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			findings = append(findings, ParityFinding{
				ID:       "ENV_KEY_MISSING_IN_ENV",
				Severity: "B",
				Loc:      ".env",
				Keys:     missing,
				Msg:      "required code keys documented in .env.example are missing from .env",
				Fix:      "add the missing keys to .env or .env.local",
			})
		}
	}

	var undocumented []string
	for k, on := range in.CodeKeys {
		if !on {
			continue
		}
		if _, inExample := exampleKeys[k]; inExample {
			continue
		}
		if _, inWorktree := worktree[k]; inWorktree {
			continue
		}
		undocumented = append(undocumented, k)
	}
	if len(undocumented) > 0 {
		sort.Strings(undocumented)
		findings = append(findings, ParityFinding{
			ID:       "ENV_KEY_UNDOCUMENTED",
			Severity: "W",
			Loc:      ".env.example",
			Keys:     undocumented,
			Msg:      "code keys are missing from both .env.example and .env",
			Fix:      "document the keys in .env.example without real values",
		})
	}

	var placeholders []string
	for k, entry := range worktree {
		if entry.Class == ValPlaceholder {
			placeholders = append(placeholders, k)
		}
	}
	if len(placeholders) > 0 {
		sort.Strings(placeholders)
		findings = append(findings, ParityFinding{
			ID:       "ENV_PLACEHOLDER_VALUE",
			Severity: "W",
			Loc:      ".env",
			Keys:     placeholders,
			Msg:      "env keys still contain placeholder values",
			Fix:      "replace placeholders in local env files with real local values",
		})
	}

	if !in.HasDynamicEnv {
		unusedCandidates := make(map[string]bool)
		for k := range worktree {
			unusedCandidates[k] = true
		}
		for k := range exampleKeys {
			unusedCandidates[k] = true
		}
		var unused []string
		for k := range unusedCandidates {
			if !in.CodeKeys[k] && !in.AllowedCodeKeys[k] {
				unused = append(unused, k)
			}
		}
		if len(unused) > 0 {
			sort.Strings(unused)
			findings = append(findings, ParityFinding{
				ID:       "ENV_KEY_UNUSED",
				Severity: "I",
				Loc:      ".env",
				Keys:     unused,
				Msg:      "env keys have no static references in code",
				Fix:      "remove unused keys or confirm they are accessed dynamically",
			})
		}
	}

	return findings
}

func mergeLexResult(dst map[string]EnvEntry, lr *LexResult) {
	if lr == nil {
		return
	}
	for _, e := range lr.Entries {
		if e.Key != "" {
			dst[e.Key] = e
		}
	}
	for k, e := range lr.ByKey {
		if k == "" {
			continue
		}
		if e.Key == "" {
			e.Key = k
		}
		dst[k] = e
	}
}
