package proto

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCommandGatePolicyWireOmitZeroAndRoundTrip(t *testing.T) {
	// Zero value and empty Rules slice must both marshal AssistantLark identically to "{}".
	for _, p := range []CommandGatePolicy{
		{},
		{Rules: []CommandGateRule{}},
	} {
		if !p.IsZero() {
			t.Fatalf("expected IsZero() == true for %+v", p)
		}
		raw, err := json.Marshal(AssistantLark{Policy: p})
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != "{}" {
			t.Fatalf("marshaled %s, want {}", raw)
		}
	}

	// Legacy flags alone marshal without a "rules" field.
	legacyOnly := AssistantLark{
		Policy: CommandGatePolicy{FullAccessAutoApprove: true},
	}
	raw, err := json.Marshal(legacyOnly)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"policy":{"full_access_auto_approve":true}}`; string(raw) != want {
		t.Fatalf("legacy flags marshaled as %s, want %s", raw, want)
	}

	// Policy with custom rules round-trips cleanly.
	withRules := AssistantLark{
		Policy: CommandGatePolicy{
			FullAccessAutoApprove: true,
			Rules: []CommandGateRule{
				{
					Name:       "deny-force-push",
					Executable: "git",
					Prefix:     []string{"git", "push", "--force"},
					Action:     CommandGateActionDeny,
					Reason:     "Force push is blocked.",
				},
				{
					Name:     "allow-workspace-cli",
					PathGlob: "/workspace/*/repo/**",
					Regex:    `mycli(\.js)?\b`,
					Modes:    []string{ModeBypass},
					Action:   CommandGateActionAllow,
				},
			},
		},
	}
	if withRules.Policy.IsZero() {
		t.Fatal("expected IsZero() == false when rules are present")
	}
	raw, err = json.Marshal(withRules)
	if err != nil {
		t.Fatal(err)
	}
	var decoded AssistantLark
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Policy.Equal(withRules.Policy) {
		t.Fatalf("round-trip mismatch:\n got: %+v\nwant: %+v", decoded.Policy, withRules.Policy)
	}
}

func TestCommandGatePolicyCloneAndEqual(t *testing.T) {
	orig := CommandGatePolicy{
		RelaxNonGatedBypassScripts: true,
		Rules: []CommandGateRule{
			{
				Name:   "r1",
				Prefix: []string{"git", "push", "--force"},
				Modes:  []string{ModeBypass},
				Action: CommandGateActionDeny,
			},
		},
	}
	cloned := orig.Clone()
	if !orig.Equal(cloned) {
		t.Fatalf("cloned policy should equal original")
	}
	cloned.Rules[0].Prefix[2] = "--force-with-lease"
	cloned.Rules[0].Modes[0] = ModeDefault
	if orig.Rules[0].Prefix[2] != "--force" || orig.Rules[0].Modes[0] != ModeBypass {
		t.Fatalf("mutating clone affected original: %+v", orig)
	}
	if orig.Equal(cloned) {
		t.Fatalf("mutated clone should no longer equal original")
	}
	if !(CommandGatePolicy{}).Equal(CommandGatePolicy{Rules: []CommandGateRule{}}) {
		t.Fatalf("nil and empty Rules slice should compare equal")
	}
}

func TestCommandGatePolicyValidate(t *testing.T) {
	validCases := []struct {
		name   string
		policy CommandGatePolicy
	}{
		{name: "zero", policy: CommandGatePolicy{}},
		{
			name: "executable_deny",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{
					{Name: "block-rm", Executable: "rm", Action: CommandGateActionDeny, Reason: "Destructive command"},
				},
			},
		},
		{
			name: "executable_path_confirm",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{
					{Executable: "/usr/local/bin/deploy-tool", Action: CommandGateActionConfirm},
				},
			},
		},
		{
			name: "prefix_confirm_with_modes",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{
					{Prefix: []string{"kubectl", "apply"}, Modes: []string{ModeBypass, ModeDefault}, Action: CommandGateActionConfirm},
				},
			},
		},
		{
			name: "path_glob_and_regex_allow",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{
					{
						Name:     "allow-tool-loop",
						PathGlob: "/workspace/*/tools/**",
						Regex:    `mycli(\.js)?\b`,
						Modes:    []string{ModeBypass, ModeDefault, "acceptEdits", "auto"},
						Action:   CommandGateActionAllow,
					},
				},
			},
		},
		{
			name: "confirm_in_plan_mode_allowed",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{
					{Executable: "curl", Modes: []string{ModePlan}, Action: CommandGateActionConfirm},
				},
			},
		},
		{
			name: "deny_lark_cli_tightening_allowed",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{
					{Executable: "lark-cli", Action: CommandGateActionDeny},
				},
			},
		},
		{
			name: "max_rules_boundary",
			policy: func() CommandGatePolicy {
				rules := make([]CommandGateRule, MaxCommandGateRules)
				for i := range rules {
					rules[i] = CommandGateRule{Executable: "tool", Action: CommandGateActionConfirm}
				}
				return CommandGatePolicy{Rules: rules}
			}(),
		},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := tc.policy.Validate(); err != nil {
				t.Fatalf("expected valid policy, got error: %v", err)
			}
		})
	}

	invalidCases := []struct {
		name    string
		policy  CommandGatePolicy
		wantSub string
	}{
		{
			name: "too_many_rules",
			policy: func() CommandGatePolicy {
				rules := make([]CommandGateRule, MaxCommandGateRules+1)
				for i := range rules {
					rules[i] = CommandGateRule{Executable: "tool", Action: CommandGateActionConfirm}
				}
				return CommandGatePolicy{Rules: rules}
			}(),
			wantSub: "exceeds maximum",
		},
		{
			name: "invalid_action",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "git", Action: "permit"}},
			},
			wantSub: "action",
		},
		{
			name: "empty_matchers",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Name: "catch-all", Action: CommandGateActionAllow}},
			},
			wantSub: "at least one of",
		},
		{
			name: "executable_with_whitespace",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "git push", Action: CommandGateActionDeny}},
			},
			wantSub: "executable",
		},
		{
			name: "executable_with_wildcard",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "git*", Action: CommandGateActionDeny}},
			},
			wantSub: "executable",
		},
		{
			name: "executable_with_dotdot",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "../bin/tool", Action: CommandGateActionAllow}},
			},
			wantSub: "executable",
		},
		{
			name: "allow_reserved_lark_cli_executable",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "/usr/local/bin/lark-cli", Action: CommandGateActionAllow}},
			},
			wantSub: "connector_gate",
		},
		{
			name: "allow_reserved_lark_cli_prefix",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Prefix: []string{"lark-cli", "im"}, Action: CommandGateActionAllow}},
			},
			wantSub: "connector_gate",
		},
		{
			name: "prefix_too_long",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{
					Prefix: make([]string, MaxCommandGateRulePrefixWords+1),
					Action: CommandGateActionDeny,
				}},
			},
			wantSub: "prefix length",
		},
		{
			name: "prefix_empty_word",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Prefix: []string{"git", "   "}, Action: CommandGateActionDeny}},
			},
			wantSub: "prefix[1]",
		},
		{
			name: "invalid_path_glob_bracket",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{PathGlob: "/workspace/[unclosed", Action: CommandGateActionDeny}},
			},
			wantSub: "path_glob",
		},
		{
			name: "invalid_path_glob_embedded_doublestar",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{PathGlob: "/workspace/foo**bar/*", Action: CommandGateActionDeny}},
			},
			wantSub: "path_glob",
		},
		{
			name: "invalid_regex_syntax",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Regex: "[unclosed(", Action: CommandGateActionDeny}},
			},
			wantSub: "regex",
		},
		{
			name: "regex_too_long",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Regex: strings.Repeat("a", MaxCommandGateRuleRegexBytes+1), Action: CommandGateActionDeny}},
			},
			wantSub: "regex length",
		},
		{
			name: "unknown_mode",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "git", Modes: []string{"superAdmin"}, Action: CommandGateActionDeny}},
			},
			wantSub: "permission mode",
		},
		{
			name: "allow_in_plan_mode_forbidden",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "mycli", Modes: []string{ModePlan}, Action: CommandGateActionAllow}},
			},
			wantSub: "not permitted with action allow",
		},
		{
			name: "name_control_chars",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Name: "bad\nname", Executable: "git", Action: CommandGateActionDeny}},
			},
			wantSub: "name",
		},
		{
			name: "name_ansi_escape_control_char",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Name: "bad\x1b[31mname", Executable: "git", Action: CommandGateActionDeny}},
			},
			wantSub: "control characters",
		},
		{
			name: "reason_c1_control_char",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "git", Action: CommandGateActionDeny, Reason: "blocked\u0085reason"}},
			},
			wantSub: "control characters",
		},
		{
			name: "executable_unicode_nbsp_space",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "git\u00a0push", Action: CommandGateActionDeny}},
			},
			wantSub: "whitespace",
		},
		{
			name: "executable_ideographic_space",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Executable: "git\u3000status", Action: CommandGateActionAllow}},
			},
			wantSub: "whitespace",
		},
		{
			name: "prefix_del_control_char",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{Prefix: []string{"git", "push\x7f"}, Action: CommandGateActionDeny}},
			},
			wantSub: "control characters",
		},
		{
			name: "path_glob_esc_control_char",
			policy: CommandGatePolicy{
				Rules: []CommandGateRule{{PathGlob: "/prod/\x1b*", Action: CommandGateActionDeny}},
			},
			wantSub: "control characters",
		},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			err := tc.policy.Validate()
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestMatchCommandGatePathGlob(t *testing.T) {
	cases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"/workspace/*/repo/**", "/workspace/alice/repo/sub/dir", true},
		{"/workspace/*/repo/**", "/workspace/alice/repo", true},
		{"/workspace/*/repo/**", "/workspace/alice/other/dir", false},
		{"/workspace/**/deploy/*.sh", "/workspace/a/b/deploy/run.sh", true},
		{"/workspace/**/deploy/*.sh", "/workspace/deploy/run.sh", true},
		{"/workspace/**/deploy/*.sh", "/workspace/deploy/run.py", false},
		{"/opt/tools/mycli.js", "/opt/tools/mycli.js", true},
		{"/opt/tools/mycli.js", "/opt/tools/other.js", false},
		{"scripts/*.sh", "scripts/build.sh", true},
		{"scripts/*.sh", "/scripts/build.sh", false},
		{"/workspace/[bad", "/workspace/a", false},
	}
	for _, tc := range cases {
		if got := MatchCommandGatePathGlob(tc.pattern, tc.target); got != tc.want {
			t.Errorf("MatchCommandGatePathGlob(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}
}
