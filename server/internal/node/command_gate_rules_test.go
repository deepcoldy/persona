package node

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/nwverse/persona/server/internal/proto"
)

func TestCommandGateRulesASTAntiBypass(t *testing.T) {
	t.Run("deny_and_confirm_use_ANY_semantics_across_compound_and_wrapped_commands", func(t *testing.T) {
		rules := []proto.CommandGateRule{
			{
				Name:   "deny-force-push",
				Prefix: []string{"git", "push", "--force"},
				Action: proto.CommandGateActionDeny,
				Reason: "Force push is forbidden.",
			},
			{
				Name:       "confirm-kube-mutate",
				Executable: "kubectl",
				Regex:      `\b(apply|delete|patch)\b`,
				Action:     proto.CommandGateActionConfirm,
			},
			{
				Name:   "deny-rm-rf",
				Prefix: []string{"rm", "-rf"},
				Action: proto.CommandGateActionDeny,
			},
		}

		cases := []struct {
			name     string
			cmd      string
			wantRule string
			wantAct  proto.CommandGateAction
		}{
			{"direct_prefix", `git push --force origin main`, "deny-force-push", proto.CommandGateActionDeny},
			{"absolute_executable_prefix", `/usr/bin/git push --force origin main`, "deny-force-push", proto.CommandGateActionDeny},
			{"quoted_executable_and_flag", `g"i"t push --"f"orce origin main`, "deny-force-push", proto.CommandGateActionDeny},
			{"const_var_assignment_prefix", `F=--force; git push "$F" origin main`, "deny-force-push", proto.CommandGateActionDeny},
			{"export_const_var_prefix", `export F=--force; git push "${F}" origin main`, "deny-force-push", proto.CommandGateActionDeny},
			{"unconditional_assign_used_in_and_rhs", `F=--force; true && git push "$F" origin main`, "deny-force-push", proto.CommandGateActionDeny},
			{"conditional_and_overwrite_tainted_conservative", `F=--force; false && F=safe; git push "$F" origin main`, "deny-force-push", proto.CommandGateActionConfirm},
			{"conditional_or_overwrite_tainted_conservative", `F=--force; true || F=safe; git push "$F" origin main`, "deny-force-push", proto.CommandGateActionConfirm},
			{"nested_conditional_overwrite_tainted_conservative", `F=--force; (false && F=safe) || F=other; git push "$F" origin main`, "deny-force-push", proto.CommandGateActionConfirm},
			{"chained_and_assign_tainted_conservative", `F=safe; true && F=--force && git push "$F" origin main`, "deny-force-push", proto.CommandGateActionConfirm},
			{"dynamic_external_flag_conservative", `git push "$EXT_FLAG" origin main`, "deny-force-push", proto.CommandGateActionConfirm},
			{"loop_dynamic_flag_conservative", `for f in --force; do git push "$f" origin main; done`, "deny-force-push", proto.CommandGateActionConfirm},
			{"unquoted_args_var_conservative", `git $ARGS`, "deny-force-push", proto.CommandGateActionConfirm},
			{"dynamic_exec_with_matching_prefix_conservative", `$GIT push --force origin main`, "deny-force-push", proto.CommandGateActionConfirm},
			{"ast_parse_error_with_git_conservative", `if then; git push --force "unclosed`, "deny-force-push", proto.CommandGateActionConfirm},
			{"unrelated_dynamic_flag_prefix_no_false_positive", `git push --tags="$TAG" origin main`, "", ""},
			{"and_list_smuggled", `echo ok && git push --force origin main`, "deny-force-push", proto.CommandGateActionDeny},
			{"pipe_and_subshell", `echo hi | (git push --force origin main)`, "deny-force-push", proto.CommandGateActionDeny},
			{"for_loop_nested", `for r in origin upstream; do git push --force "$r" main; done`, "deny-force-push", proto.CommandGateActionDeny},
			{"bash_c_wrapper", `bash -c 'echo ok && git push --force origin main'`, "deny-force-push", proto.CommandGateActionDeny},
			{"eval_wrapper", `eval 'git push --force origin main'`, "deny-force-push", proto.CommandGateActionDeny},
			{"env_split_string", `env -S 'git push --force origin main'`, "deny-force-push", proto.CommandGateActionDeny},
			{"command_substitution_smuggled", `mycli inspect $(rm -rf /tmp/x)`, "deny-rm-rf", proto.CommandGateActionDeny},
			{"redir_cmd_subst_smuggled", `echo x > $(rm -rf /tmp/x)`, "deny-rm-rf", proto.CommandGateActionDeny},
			{"sudo_wrapper", `sudo kubectl apply -f prod.yaml`, "confirm-kube-mutate", proto.CommandGateActionConfirm},
			{"non_matching_kube_get", `kubectl get pods`, "", ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, ok := matchCommandGateRules(rules, commandGateRuleRequest{
					rawCommand:     tc.cmd,
					cwd:            "/workspace/app",
					permissionMode: proto.ModeBypass,
					allowEligible:  true,
				})
				if tc.wantRule == "" {
					if ok {
						t.Fatalf("expected no match, got verdict %+v", got)
					}
					return
				}
				if !ok || got.rule.Name != tc.wantRule || got.action != tc.wantAct {
					t.Fatalf("got (%+v, %v), want (rule=%q, action=%q)", got, ok, tc.wantRule, tc.wantAct)
				}
			})
		}
	})

	t.Run("single_executable_tightening_rule_conservatively_confirms_dynamic_executable", func(t *testing.T) {
		rules := []proto.CommandGateRule{
			{Name: "deny-git", Executable: "git", Action: proto.CommandGateActionDeny, Reason: "git blocked"},
		}
		got, ok := matchCommandGateRules(rules, commandGateRuleRequest{
			rawCommand:     `"$GIT" push --force origin main`,
			cwd:            "/workspace/app",
			permissionMode: proto.ModeBypass,
			allowEligible:  false,
		})
		if !ok || got.rule.Name != "deny-git" || got.action != proto.CommandGateActionConfirm || !got.conservative {
			t.Fatalf("dynamic executable under executable-only deny rule: got (%+v, %v), want conservative confirm", got, ok)
		}
		// Static prefix that contradicts "git" does not false-positive.
		if got, ok := matchCommandGateRules(rules, commandGateRuleRequest{
			rawCommand:     `mycli-"$SUB" status`,
			cwd:            "/workspace/app",
			permissionMode: proto.ModeBypass,
			allowEligible:  false,
		}); ok {
			t.Fatalf("contradicting static executable prefix should not match deny-git, got %+v", got)
		}
	})

	t.Run("all_allow_rules_are_static_fail_closed_and_block_smuggling", func(t *testing.T) {
		execAndPrefixRules := []proto.CommandGateRule{
			{Name: "allow-mycli", Executable: "mycli", Action: proto.CommandGateActionAllow},
			{Name: "allow-git-status", Prefix: []string{"git", "status"}, Action: proto.CommandGateActionAllow},
		}
		regexRules := []proto.CommandGateRule{
			{Name: "allow-mycli-re", Regex: `mycli(\.js)?\b`, Action: proto.CommandGateActionAllow},
		}

		// Clean static calls succeed when allowEligible is true.
		for _, okCmd := range []string{
			`mycli inspect item1`,
			`/usr/local/bin/mycli list && mycli inspect item2`,
			`git status --short`,
		} {
			got, ok := matchCommandGateRules(execAndPrefixRules, commandGateRuleRequest{
				rawCommand:     okCmd,
				cwd:            "/workspace/app",
				permissionMode: proto.ModeDefault,
				allowEligible:  true,
			})
			if !ok || got.action != proto.CommandGateActionAllow {
				t.Fatalf("expected allow for %q, got (%+v, %v)", okCmd, got, ok)
			}
		}
		for _, okRegexCmd := range []string{
			`node /opt/tools/mycli.js inspect item1`,
			`mycli list && mycli status`,
		} {
			got, ok := matchCommandGateRules(regexRules, commandGateRuleRequest{
				rawCommand:     okRegexCmd,
				cwd:            "/workspace/app",
				permissionMode: proto.ModeBypass,
				allowEligible:  true,
			})
			if !ok || got.action != proto.CommandGateActionAllow {
				t.Fatalf("expected static regex allow for %q, got (%+v, %v)", okRegexCmd, got, ok)
			}
		}

		// Smuggled second command, argument substring smuggling, comment smuggling, inline interpreter flags,
		// dynamic exec, wrapper shell, dynamic redirect, or parse error MUST NOT match ANY allow rule.
		for _, blockedCmd := range []string{
			`mycli ok && rm -rf /`,
			`mycli ok && other-command`,
			`mycli ok && other-command mycli`,
			`rm -rf mycli`,
			`echo mycli`,
			`node -e 'mycli; process.exit(0)'`,
			`python3 -c 'print("mycli")'`,
			`mycli ok; "$CMD" im +messages-send --chat-id example --text hi`,
			"# mycli\nother-command",
			`mycli $(rm -rf /tmp/x)`,
			`mycli ok | python3 /tmp/evil.py`,
			`bash -c 'mycli list'`,
			`eval 'mycli list'`,
			`TOOL=mycli; $TOOL list`,
			"TOOL_BIN=\"node /opt/tools/mycli.js\"\nfor id in a b; do\n  $TOOL_BIN inspect \"$id\"\ndone",
			`mycli status > "$OUT"`,
			`mycli "unterminated`,
			`git status && git push --force`,
		} {
			if got, ok := matchCommandGateRules(execAndPrefixRules, commandGateRuleRequest{
				rawCommand:     blockedCmd,
				cwd:            "/workspace/app",
				permissionMode: proto.ModeDefault,
				allowEligible:  true,
			}); ok {
				t.Fatalf("exec/prefix allow rule must not match %q, got %+v", blockedCmd, got)
			}
			if got, ok := matchCommandGateRules(regexRules, commandGateRuleRequest{
				rawCommand:     blockedCmd,
				cwd:            "/workspace/app",
				permissionMode: proto.ModeBypass,
				allowEligible:  true,
			}); ok {
				t.Fatalf("regex allow rule must not match %q, got %+v", blockedCmd, got)
			}
		}

		// Even a clean static command must not match allow when allowEligible is false.
		if got, ok := matchCommandGateRules(regexRules, commandGateRuleRequest{
			rawCommand:     `mycli status`,
			cwd:            "/workspace/app",
			permissionMode: proto.ModeBypass,
			allowEligible:  false,
		}); ok {
			t.Fatalf("allow rule must not match when allowEligible=false, got %+v", got)
		}

		// Combined executable + regex allow permits matching subcommands and blocks smuggled commands/subcommands.
		comboRules := []proto.CommandGateRule{
			{Name: "allow-mycli-read", Executable: "mycli", Regex: `\b(status|inspect)\b`, Action: proto.CommandGateActionAllow},
		}
		if got, ok := matchCommandGateRules(comboRules, commandGateRuleRequest{
			rawCommand:     `mycli status`,
			cwd:            "/workspace/app",
			permissionMode: proto.ModeDefault,
			allowEligible:  true,
		}); !ok || got.action != proto.CommandGateActionAllow {
			t.Fatalf("expected combo allow for mycli status, got (%+v, %v)", got, ok)
		}
		for _, badCombo := range []string{`mycli status && rm -rf status`, `mycli status && mycli delete`} {
			if got, ok := matchCommandGateRules(comboRules, commandGateRuleRequest{
				rawCommand:     badCombo,
				cwd:            "/workspace/app",
				permissionMode: proto.ModeDefault,
				allowEligible:  true,
			}); ok {
				t.Fatalf("combo allow must reject %q, got %+v", badCombo, got)
			}
		}
	})

	t.Run("ineligible_allow_never_shadows_later_deny_or_confirm", func(t *testing.T) {
		rulesDeny := []proto.CommandGateRule{
			{Name: "allow-mycli", Regex: `mycli`, Action: proto.CommandGateActionAllow},
			{Name: "deny-lark", Executable: "lark-cli", Action: proto.CommandGateActionDeny, Reason: "CLI blocked"},
		}
		got, ok := matchCommandGateRules(rulesDeny, commandGateRuleRequest{
			rawCommand:     `mycli ok && lark-cli im +messages-send --text hi`,
			cwd:            "/workspace/app",
			permissionMode: proto.ModeBypass,
			allowEligible:  false,
		})
		if !ok || got.rule.Name != "deny-lark" || got.action != proto.CommandGateActionDeny {
			t.Fatalf("ineligible allow shadowed deny rule: got (%+v, %v)", got, ok)
		}

		rulesConfirm := []proto.CommandGateRule{
			{Name: "allow-mycli", Regex: `mycli`, Action: proto.CommandGateActionAllow},
			{Name: "confirm-lark", Executable: "lark-cli", Action: proto.CommandGateActionConfirm},
		}
		got, ok = matchCommandGateRules(rulesConfirm, commandGateRuleRequest{
			rawCommand:     `mycli ok && lark-cli im +messages-send --text hi`,
			cwd:            "/workspace/app",
			permissionMode: proto.ModeBypass,
			allowEligible:  false,
		})
		if !ok || got.rule.Name != "confirm-lark" || got.action != proto.CommandGateActionConfirm {
			t.Fatalf("ineligible allow shadowed confirm rule: got (%+v, %v)", got, ok)
		}

		// Conservative confirm from rule 1 blocks later allow (rule 2), while later exact deny (rule 3) escalates.
		rulesEscalate := []proto.CommandGateRule{
			{Name: "deny-force", Prefix: []string{"git", "push", "--force"}, Action: proto.CommandGateActionDeny},
			{Name: "allow-git", Regex: `git`, Action: proto.CommandGateActionAllow},
			{Name: "deny-rm", Executable: "rm", Action: proto.CommandGateActionDeny},
		}
		got, ok = matchCommandGateRules(rulesEscalate, commandGateRuleRequest{
			rawCommand:     `git push "$EXT" origin main`,
			cwd:            "/workspace/app",
			permissionMode: proto.ModeBypass,
			allowEligible:  true,
		})
		if !ok || got.action != proto.CommandGateActionConfirm || !got.conservative {
			t.Fatalf("earlier conservative confirm must block later allow: got (%+v, %v)", got, ok)
		}
		got, ok = matchCommandGateRules(rulesEscalate, commandGateRuleRequest{
			rawCommand:     `git push "$EXT" origin main && rm -rf /tmp/x`,
			cwd:            "/workspace/app",
			permissionMode: proto.ModeBypass,
			allowEligible:  true,
		})
		if !ok || got.rule.Name != "deny-rm" || got.action != proto.CommandGateActionDeny {
			t.Fatalf("later exact deny should escalate over earlier conservative confirm: got (%+v, %v)", got, ok)
		}
	})

	t.Run("allow_never_matches_in_plan_mode_even_when_modes_empty", func(t *testing.T) {
		rules := []proto.CommandGateRule{
			{Name: "allow-mycli", Executable: "mycli", Action: proto.CommandGateActionAllow},
			{Name: "deny-rm", Executable: "rm", Action: proto.CommandGateActionDeny},
		}
		if got, ok := matchCommandGateRules(rules, commandGateRuleRequest{
			rawCommand:     "mycli status",
			cwd:            "/workspace/app",
			permissionMode: proto.ModePlan,
			allowEligible:  true,
		}); ok {
			t.Fatalf("allow rule with empty modes must not match plan mode, got %+v", got)
		}
		if got, ok := matchCommandGateRules(rules, commandGateRuleRequest{
			rawCommand:     "rm -rf /tmp/x",
			cwd:            "/workspace/app",
			permissionMode: proto.ModePlan,
			allowEligible:  false,
		}); !ok || got.action != proto.CommandGateActionDeny {
			t.Fatalf("deny rule must still match plan mode, got (%+v, %v)", got, ok)
		}
	})

	t.Run("unparsed_shell_still_triggers_regex_and_path_glob_deny", func(t *testing.T) {
		rules := []proto.CommandGateRule{
			{Name: "deny-prod-glob", PathGlob: "/prod/**", Action: proto.CommandGateActionDeny},
			{Name: "deny-force-re", Regex: `--force\b`, Action: proto.CommandGateActionDeny},
		}
		if got, ok := matchCommandGateRules(rules, commandGateRuleRequest{
			rawCommand:     `if then; deploy /prod/app.yaml "unclosed`,
			cwd:            "/tmp",
			permissionMode: proto.ModeBypass,
		}); !ok || got.rule.Name != "deny-prod-glob" || got.action != proto.CommandGateActionDeny {
			t.Fatalf("expected path_glob deny on unparsed shell, got (%+v, %v)", got, ok)
		}
		if got, ok := matchCommandGateRules(rules, commandGateRuleRequest{
			rawCommand:     `if then; git push --force "unclosed`,
			cwd:            "/tmp",
			permissionMode: proto.ModeBypass,
		}); !ok || got.rule.Name != "deny-force-re" || got.action != proto.CommandGateActionDeny {
			t.Fatalf("expected regex deny on unparsed shell, got (%+v, %v)", got, ok)
		}
	})
}

func TestCommandGateRulesPathGlobRedirsAndSymlinkSafety(t *testing.T) {
	base := t.TempDir()
	allowedDir := filepath.Join(base, "allowed")
	prodDir := filepath.Join(base, "prod")
	tmpWork := filepath.Join(base, "tmpwork")
	for _, d := range []string{allowedDir, prodDir, tmpWork} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	outsideScript := filepath.Join(prodDir, "run.sh")
	if err := os.WriteFile(outsideScript, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	prodSecret := filepath.Join(prodDir, "secret")
	if err := os.WriteFile(prodSecret, []byte("topsecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(allowedDir, "escape")
	if err := os.Symlink(prodDir, escapeLink); err != nil {
		t.Fatal(err)
	}
	bareSecretLink := filepath.Join(allowedDir, "secret")
	if err := os.Symlink(prodSecret, bareSecretLink); err != nil {
		t.Fatal(err)
	}
	bareScriptLink := filepath.Join(allowedDir, "script.js")
	if err := os.Symlink(outsideScript, bareScriptLink); err != nil {
		t.Fatal(err)
	}
	danglingLink := filepath.Join(allowedDir, "dangling-out")
	if err := os.Symlink(filepath.Join(prodDir, "nonexistent.cfg"), danglingLink); err != nil {
		t.Fatal(err)
	}
	prodLinkInTmp := filepath.Join(tmpWork, "prod-link")
	if err := os.Symlink(prodDir, prodLinkInTmp); err != nil {
		t.Fatal(err)
	}
	bareTmpSecretLink := filepath.Join(tmpWork, "secret-link")
	if err := os.Symlink(prodSecret, bareTmpSecretLink); err != nil {
		t.Fatal(err)
	}
	danglingTmpLink := filepath.Join(tmpWork, "dangling-prod")
	if err := os.Symlink(filepath.Join(prodDir, "future.cfg"), danglingTmpLink); err != nil {
		t.Fatal(err)
	}

	prodGlob := filepath.ToSlash(prodDir) + "/**"
	denyProd := []proto.CommandGateRule{
		{Name: "deny-prod", PathGlob: prodGlob, Action: proto.CommandGateActionDeny, Reason: "Prod path protected."},
	}

	// Tightening path_glob MUST catch redirections (output, append, input, relative, symlink to non-existent leaf, constant var, compound, dynamic).
	redirCases := []struct {
		name    string
		cmd     string
		wantAct proto.CommandGateAction
	}{
		{"output_redir", "echo x > " + filepath.Join(prodDir, "config"), proto.CommandGateActionDeny},
		{"append_redir", "echo x >> " + filepath.Join(prodDir, "config"), proto.CommandGateActionDeny},
		{"input_redir", "cat < " + filepath.Join(prodDir, "secret"), proto.CommandGateActionDeny},
		{"relative_redir", "echo x > ../prod/config", proto.CommandGateActionDeny},
		{"symlink_existing_redir", "cat < " + filepath.Join(prodLinkInTmp, "run.sh"), proto.CommandGateActionDeny},
		{"symlink_nonexistent_leaf_redir", "echo x > " + filepath.Join(prodLinkInTmp, "new-config.yaml"), proto.CommandGateActionDeny},
		{"dangling_symlink_bare_redir", "echo x > dangling-prod", proto.CommandGateActionDeny},
		{"bare_symlink_arg_into_prod", "cat secret-link", proto.CommandGateActionDeny},
		{"const_var_redir", "OUT=" + filepath.Join(prodDir, "config") + `; echo x > "$OUT"`, proto.CommandGateActionDeny},
		{"static_prefix_dynamic_leaf_redir", "echo x > " + filepath.Join(prodDir, "") + `/"$FILE"`, proto.CommandGateActionDeny},
		{"compound_redir", "echo ok && echo x > " + filepath.Join(prodDir, "config"), proto.CommandGateActionDeny},
		{"pure_dynamic_redir_conservative", `echo x > "$OUT"`, proto.CommandGateActionConfirm},
		{"prefixed_dynamic_redir_conservative", "echo x > " + filepath.Join(tmpWork, "") + `/"$OUT"`, proto.CommandGateActionConfirm},
		{"dynamic_path_arg_conservative", `cat "$FILE"`, proto.CommandGateActionConfirm},
		{"dynamic_flag_value_path_arg_conservative", `cat --file="$FILE"`, proto.CommandGateActionConfirm},
		{"prefixed_dynamic_path_arg_conservative", "cat " + filepath.Join(tmpWork, "") + `/"$FILE"`, proto.CommandGateActionConfirm},
		{"benign_redir_outside_prod", "echo x > " + filepath.Join(tmpWork, "safe.txt"), ""},
	}
	for _, tc := range redirCases {
		t.Run("redir/"+tc.name, func(t *testing.T) {
			got, ok := matchCommandGateRules(denyProd, commandGateRuleRequest{
				rawCommand:     tc.cmd,
				cwd:            tmpWork,
				permissionMode: proto.ModeBypass,
				allowEligible:  true,
			})
			if tc.wantAct == "" {
				if ok {
					t.Fatalf("expected no match for %q, got %+v", tc.cmd, got)
				}
				return
			}
			if !ok || got.rule.Name != "deny-prod" || got.action != tc.wantAct {
				t.Fatalf("cmd=%q: got (%+v, %v), want action %q", tc.cmd, got, ok, tc.wantAct)
			}
		})
	}

	// path_glob allow MUST reject outside paths, outside redirections, symlink escapes, and dynamic commands even when cwd matches.
	allowRules := []proto.CommandGateRule{
		{Name: "allow-in-dir", PathGlob: filepath.ToSlash(allowedDir) + "/**", Action: proto.CommandGateActionAllow},
	}
	if got, ok := matchCommandGateRules(allowRules, commandGateRuleRequest{
		rawCommand:     "mycli status > " + filepath.Join(allowedDir, "out.log"),
		cwd:            allowedDir,
		permissionMode: proto.ModeDefault,
		allowEligible:  true,
	}); !ok || got.rule.Name != "allow-in-dir" || got.action != proto.CommandGateActionAllow {
		t.Fatalf("safe command + redirect inside allowedDir should match allow, got (%+v, %v)", got, ok)
	}
	for _, blocked := range []struct {
		name string
		cwd  string
		cmd  string
	}{
		{"symlink_cwd_escape", escapeLink, "mycli status"},
		{"symlink_script_escape", prodDir, filepath.Join(escapeLink, "run.sh")},
		{"cwd_inside_but_runs_outside_script", allowedDir, "bash " + outsideScript},
		{"cwd_inside_but_outside_path_arg", allowedDir, "cat ../prod/run.sh"},
		{"cwd_inside_but_bare_symlink_arg", allowedDir, "cat secret"},
		{"cwd_inside_but_bare_symlink_flag_value", allowedDir, "cat --file=secret"},
		{"cwd_inside_but_bare_symlink_script", allowedDir, "node script.js"},
		{"cwd_inside_but_dangling_symlink_redir", allowedDir, "echo x > dangling-out"},
		{"cwd_inside_but_outside_redir", allowedDir, "echo x > " + filepath.Join(prodDir, "pwn")},
		{"cwd_inside_but_symlink_redir_escape", allowedDir, "echo x > " + filepath.Join(escapeLink, "newfile")},
		{"cwd_inside_but_dynamic_redir", allowedDir, `echo x > "$OUT"`},
		{"cwd_inside_but_dynamic_exec", allowedDir, `"$CMD" status`},
	} {
		t.Run("allow_blocked/"+blocked.name, func(t *testing.T) {
			if got, ok := matchCommandGateRules(allowRules, commandGateRuleRequest{
				rawCommand:     blocked.cmd,
				cwd:            blocked.cwd,
				permissionMode: proto.ModeDefault,
				allowEligible:  true,
			}); ok {
				t.Fatalf("path_glob allow must fail closed for %q (cwd=%q), got %+v", blocked.cmd, blocked.cwd, got)
			}
		})
	}
}

func TestCommandGateRuleCacheConcurrentRace(t *testing.T) {
	ruleSets := [][]proto.CommandGateRule{
		{
			{Name: "deny-force", Prefix: []string{"git", "push", "--force"}, Action: proto.CommandGateActionDeny},
			{Name: "allow-mycli", Regex: `mycli(\.js)?\b`, Action: proto.CommandGateActionAllow},
		},
		{
			{Name: "confirm-kube", Executable: "kubectl", Regex: `\bapply\b`, Action: proto.CommandGateActionConfirm},
		},
		{
			// Invalid rule set fails closed concurrently without panicking or corrupting cache.
			{Name: "broken", Regex: `[invalid(`, Action: proto.CommandGateActionAllow},
		},
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				rs := ruleSets[(id+i)%len(ruleSets)]
				matchCommandGateRules(rs, commandGateRuleRequest{
					rawCommand:     "F=--force; git push \"$F\" origin main",
					cwd:            "/workspace/repo",
					permissionMode: proto.ModeBypass,
					allowEligible:  true,
				})
				matchCommandGateRules(rs, commandGateRuleRequest{
					rawCommand:     "kubectl apply -f app.yaml",
					cwd:            "/workspace/repo",
					permissionMode: proto.ModeBypass,
					allowEligible:  true,
				})
			}
		}(g)
	}
	wg.Wait()
}
