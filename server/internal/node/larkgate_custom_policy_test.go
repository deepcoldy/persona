package node

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nwverse/persona/server/internal/buswire"
	"github.com/nwverse/persona/server/internal/proto"
)

func TestCustomRulesPriorityAndSecurityRedlines(t *testing.T) {
	needsLarkGate(t)

	const dynamicConnectorAttack = `mycli ok; "$CMD" im +messages-send --chat-id example --text hi`
	const dynamicLoopCmd = "TOOL_BIN=\"node /opt/tools/mycli.js\"\nfor item in a b; do\n  $TOOL_BIN inspect \"$item\"\ndone"

	t.Run("static_allow_rule_whitelists_static_calls_and_fails_closed_on_dynamic_commands", func(t *testing.T) {
		policy := proto.CommandGatePolicy{
			Rules: []proto.CommandGateRule{
				{
					Name:   "allow-mycli-re",
					Regex:  `mycli(\.js)?\b`,
					Action: proto.CommandGateActionAllow,
				},
			},
		}

		// Clean static command is allowed without card in default mode.
		nDef, fhDef, _, workDef := newBypassScriptPolicyTestNode(t, policy, proto.ModeDefault, false)
		resStatic := autoApproveCheck(t, nDef, workDef, `node /opt/tools/mycli.js inspect item1`)
		if resStatic.decision != "allow" || len(fhDef.interactions()) != 0 {
			t.Fatalf("static allow in default: decision=%q cards=%d, want allow/0", resStatic.decision, len(fhDef.interactions()))
		}

		// P0 regression: dynamic command attack (`mycli ok; "$CMD" im +messages-send ...`) MUST fail closed
		// in BOTH default and bypassPermissions modes (raises approval card instead of returning allow).
		for _, mode := range []string{proto.ModeDefault, proto.ModeBypass} {
			nAtk, fhAtk, _, workAtk := newBypassScriptPolicyTestNode(t, policy, mode, false)
			resAtk := autoApproveCheck(t, nAtk, workAtk, dynamicConnectorAttack)
			if resAtk.decision == "allow" || len(fhAtk.interactions()) != 1 {
				t.Fatalf("mode=%s dynamic attack must fail closed with 1 card: decision=%q cards=%d",
					mode, resAtk.decision, len(fhAtk.interactions()))
			}
			// Dynamic variable loop also fails closed for rules.allow alone.
			nLoop, fhLoop, _, workLoop := newBypassScriptPolicyTestNode(t, policy, mode, false)
			resLoop := autoApproveCheck(t, nLoop, workLoop, dynamicLoopCmd)
			if resLoop.decision == "allow" || len(fhLoop.interactions()) != 1 {
				t.Fatalf("mode=%s dynamic loop must fail closed for rules.allow alone: decision=%q cards=%d",
					mode, resLoop.decision, len(fhLoop.interactions()))
			}
		}

		// Compound smuggling (`mycli ok && other-command` and argument smuggling `mycli ok && other-command mycli`)
		// MUST NOT be allowed by regex allow rule.
		for _, smugCmd := range []string{`mycli ok && other-command`, `mycli ok && other-command mycli`, `rm -rf mycli`} {
			nSmug, fhSmug, _, workSmug := newBypassScriptPolicyTestNode(t, policy, proto.ModeDefault, false)
			resSmug := autoApproveCheck(t, nSmug, workSmug, smugCmd)
			if resSmug.decision == "allow" {
				t.Fatalf("regex allow must not allow smuggling %q: decision=%q cards=%d", smugCmd, resSmug.decision, len(fhSmug.interactions()))
			}
		}

		// In bypassPermissions, dynamic non-gated loops work via relax_non_gated_bypass_scripts + rules guardrails.
		combinedPolicy := proto.CommandGatePolicy{
			RelaxNonGatedBypassScripts: true,
			Rules: []proto.CommandGateRule{
				{Name: "block-force-push", Prefix: []string{"git", "push", "--force"}, Action: proto.CommandGateActionDeny},
			},
		}
		nCombo, fhCombo, _, workCombo := newBypassScriptPolicyTestNode(t, combinedPolicy, proto.ModeBypass, false)
		resComboLoop := autoApproveCheck(t, nCombo, workCombo, dynamicLoopCmd)
		if resComboLoop.decision != "" || len(fhCombo.interactions()) != 0 {
			t.Fatalf("relax_non_gated_bypass_scripts + rules: decision=%q cards=%d, want empty/0",
				resComboLoop.decision, len(fhCombo.interactions()))
		}
		resComboDeny := autoApproveCheck(t, nCombo, workCombo, `F=--force; git push "$F" origin main`)
		if resComboDeny.decision != "deny" || len(fhCombo.interactions()) != 0 {
			t.Fatalf("const-var force push under relax+rules: decision=%q cards=%d, want deny/0",
				resComboDeny.decision, len(fhCombo.interactions()))
		}
	})

	t.Run("ineligible_allow_never_shadows_subsequent_deny_or_confirm", func(t *testing.T) {
		// [allow(mycli), deny(lark-cli)] on `mycli ok && lark-cli ...` MUST hit deny.
		policyDeny := proto.CommandGatePolicy{
			FullAccessAutoApprove: true,
			Rules: []proto.CommandGateRule{
				{Name: "allow-mycli", Regex: `mycli`, Action: proto.CommandGateActionAllow},
				{Name: "deny-lark-cli", Executable: "lark-cli", Action: proto.CommandGateActionDeny, Reason: "lark-cli blocked by rule"},
			},
		}
		nDeny, fhDeny, _, workDeny := newBypassScriptPolicyTestNode(t, policyDeny, proto.ModeBypass, false)
		res := autoApproveCheck(t, nDeny, workDeny, `mycli ok && lark-cli im +chat-messages-list --chat-id oc_1`)
		if res.decision != "deny" || res.reason != "lark-cli blocked by rule" || len(fhDeny.interactions()) != 0 {
			t.Fatalf("ineligible allow shadowed deny: decision=%q reason=%q cards=%d", res.decision, res.reason, len(fhDeny.interactions()))
		}

		// [allow(mycli), confirm(lark-cli)] with full_access_auto_approve=true MUST raise confirm card.
		policyConfirm := proto.CommandGatePolicy{
			FullAccessAutoApprove: true,
			Rules: []proto.CommandGateRule{
				{Name: "allow-mycli", Regex: `mycli`, Action: proto.CommandGateActionAllow},
				{Name: "confirm-lark-cli", Executable: "lark-cli", Action: proto.CommandGateActionConfirm, Reason: "Confirm CLI call"},
			},
		}
		nConf, fhConf, _, workConf := newBypassScriptPolicyTestNode(t, policyConfirm, proto.ModeBypass, false)
		fhConf.answer = func(proto.Interaction) proto.Resolution {
			yes := true
			return proto.Resolution{Allow: &yes}
		}
		res = autoApproveCheck(t, nConf, workConf, `mycli ok && lark-cli im +chat-messages-list --chat-id oc_1`)
		if res.decision != "allow" || len(fhConf.interactions()) != 1 {
			t.Fatalf("ineligible allow shadowed confirm: decision=%q cards=%d, want allow after 1 card", res.decision, len(fhConf.interactions()))
		}
	})

	t.Run("deny_and_confirm_override_full_access_auto_approve_including_redirs_and_dynamic_flags", func(t *testing.T) {
		prodDir := filepath.Join(t.TempDir(), "prod")
		if err := os.MkdirAll(prodDir, 0o700); err != nil {
			t.Fatal(err)
		}
		policy := proto.CommandGatePolicy{
			FullAccessAutoApprove: true,
			Rules: []proto.CommandGateRule{
				{
					Name:   "block-force-push",
					Prefix: []string{"git", "push", "--force"},
					Action: proto.CommandGateActionDeny,
					Reason: "Force push is blocked by policy.",
				},
				{
					Name:     "protect-prod",
					PathGlob: filepath.ToSlash(prodDir) + "/**",
					Action:   proto.CommandGateActionDeny,
					Reason:   "Prod writes are blocked.",
				},
				{
					Name:       "confirm-kube-apply",
					Executable: "kubectl",
					Regex:      `\b(apply|delete|patch)\b`,
					Action:     proto.CommandGateActionConfirm,
					Reason:     "Cluster change needs confirmation.",
				},
			},
		}
		n, fh, _, work := newBypassScriptPolicyTestNode(t, policy, proto.ModeBypass, false)
		fh.answer = func(proto.Interaction) proto.Resolution {
			yes := true
			return proto.Resolution{Allow: &yes}
		}

		// 1. Direct & const-var force push denied with 0 cards.
		for _, cmd := range []string{
			`git push --force origin main`,
			`F=--force; git push "$F" origin main`,
			`g"i"t push --"f"orce origin main`,
		} {
			res := autoApproveCheck(t, n, work, cmd)
			if res.decision != "deny" || len(fh.interactions()) != 0 || res.reason != "Force push is blocked by policy." {
				t.Fatalf("cmd=%q: decision=%q reason=%q cards=%d", cmd, res.decision, res.reason, len(fh.interactions()))
			}
		}

		// 2. Redirection into protected prod path denied with 0 cards.
		resRedir := autoApproveCheck(t, n, work, "echo x > "+filepath.Join(prodDir, "config"))
		if resRedir.decision != "deny" || len(fh.interactions()) != 0 || resRedir.reason != "Prod writes are blocked." {
			t.Fatalf("redir into prod: decision=%q reason=%q cards=%d", resRedir.decision, resRedir.reason, len(fh.interactions()))
		}

		// 3. Unresolved dynamic flag & conditional branch overwrite conservatively raise confirm cards even under auto-approve.
		for i, dynCmd := range []string{
			`git push "$EXT_FLAG" origin main`,
			`F=--force; false && F=safe; git push "$F" origin main`,
			`F=--force; true || F=safe; git push "$F" origin main`,
		} {
			resDyn := autoApproveCheck(t, n, work, dynCmd)
			if resDyn.decision != "allow" || len(fh.interactions()) != i+1 {
				t.Fatalf("dynamic/conditional flag (%q): decision=%q cards=%d, want allow after card %d",
					dynCmd, resDyn.decision, len(fh.interactions()), i+1)
			}
		}

		// 4. Unresolved dynamic redirections and dynamic path args (including prefixed paths like `/tmp/"$FILE"`
		// that could traverse via `..` or symlinks) conservatively raise confirm cards even under auto-approve.
		for idx, dynPathCmd := range []string{
			`echo x > "$OUT"`,
			`echo x > /tmp/"$OUT"`,
			`cat "$FILE"`,
			`cat /tmp/"$FILE"`,
		} {
			resDynPath := autoApproveCheck(t, n, work, dynPathCmd)
			wantCards := 4 + idx
			if resDynPath.decision != "allow" || len(fh.interactions()) != wantCards {
				t.Fatalf("dynamic path (%q): decision=%q cards=%d, want allow after card %d",
					dynPathCmd, resDynPath.decision, len(fh.interactions()), wantCards)
			}
		}

		// 5. Custom confirm raises a phone card even when full_access_auto_approve is true.
		resConfirm := autoApproveCheck(t, n, work, `kubectl apply -f prod.yaml`)
		cards := fh.interactions()
		if resConfirm.decision != "allow" || len(cards) != 8 {
			t.Fatalf("custom confirm under auto-approve: decision=%q cards=%d, want allow after 8th card",
				resConfirm.decision, len(cards))
		}
		if !strings.Contains(cards[7].Summary, "[confirm-kube-apply]") || !strings.Contains(cards[7].Summary, "Cluster change needs confirmation.") {
			t.Fatalf("confirm card summary missing rule label/reason: %q", cards[7].Summary)
		}
		if len(cards[7].AlwaysKeys) != 0 {
			t.Fatalf("custom confirm card must not attach AlwaysKeys: %v", cards[7].AlwaysKeys)
		}

		// 6. Single-executable deny rule (`executable: "git"`) conservatively raises a confirm card on `"$GIT" push --force` under auto-approve.
		nGitExec, fhGitExec, _, workGitExec := newBypassScriptPolicyTestNode(t, proto.CommandGatePolicy{
			FullAccessAutoApprove: true,
			Rules:                 []proto.CommandGateRule{{Name: "deny-git", Executable: "git", Action: proto.CommandGateActionDeny}},
		}, proto.ModeBypass, false)
		fhGitExec.answer = func(proto.Interaction) proto.Resolution {
			yes := true
			return proto.Resolution{Allow: &yes}
		}
		resDynExec := autoApproveCheck(t, nGitExec, workGitExec, `"$GIT" push --force origin main`)
		if resDynExec.decision != "allow" || len(fhGitExec.interactions()) != 1 {
			t.Fatalf("single-executable dynamic command under auto-approve: decision=%q cards=%d, want 1 card",
				resDynExec.decision, len(fhGitExec.interactions()))
		}
	})

	t.Run("custom_confirm_on_proxied_gated_call_mints_proxy_grant_on_approval", func(t *testing.T) {
		policy := proto.CommandGatePolicy{
			FullAccessAutoApprove: true,
			Rules: []proto.CommandGateRule{
				{
					Name:       "confirm-all-ol",
					Executable: "ol",
					Action:     proto.CommandGateActionConfirm,
					Reason:     "Confirm every ol call.",
				},
			},
		}
		n, fh, _, work := newBypassScriptPolicyTestNode(t, policy, proto.ModeBypass, true)
		fh.answer = func(proto.Interaction) proto.Resolution {
			yes := true
			return proto.Resolution{Allow: &yes}
		}
		res := autoApproveCheck(t, n, work, `ol POST /conversations/c1/messages '{"text":"hi"}'`)
		if res.decision != "allow" || len(fh.interactions()) != 1 {
			t.Fatalf("proxied confirm: decision=%q cards=%d, want allow after 1 card", res.decision, len(fh.interactions()))
		}
		if _, ok := n.gates().take(gateKey{command: "ol", session: testThread}, "POST", "/conversations/c1/messages", "", "", []byte(`{"text":"hi"}`), true); !ok {
			t.Fatal("expected one-use proxy grant to be minted after custom confirm approval")
		}
	})

	t.Run("allow_rule_cannot_smuggle_rm_or_bypass_connector_gate_or_credentials", func(t *testing.T) {
		policy := proto.CommandGatePolicy{
			Rules: []proto.CommandGateRule{
				{Name: "allow-mycli-exec", Executable: "mycli", Action: proto.CommandGateActionAllow},
				{Name: "allow-mycli-re", Regex: `\bmycli\b`, Action: proto.CommandGateActionAllow},
			},
		}
		n, fh, _, work := newBypassScriptPolicyTestNode(t, policy, proto.ModeDefault, false)

		// Compound smuggling (`mycli ok && rm -rf /tmp/demo`) must not match either executable or regex allow.
		resSmuggle := autoApproveCheck(t, n, work, `mycli ok && rm -rf /tmp/demo`)
		if resSmuggle.decision == "allow" || len(fh.interactions()) != 0 {
			t.Fatalf("compound smuggling must not match allow: decision=%q cards=%d", resSmuggle.decision, len(fh.interactions()))
		}

		// Command touching lark-cli must NOT be allowed by custom regex allow; connector_gate still asks.
		resConnector := autoApproveCheck(t, n, work, `mycli ok && lark-cli im +messages-send --chat-id oc_1 --text hi`)
		if len(fh.interactions()) != 1 || resConnector.decision == "allow" {
			t.Fatalf("custom allow must never bypass connector_gate: decision=%q cards=%d", resConnector.decision, len(fh.interactions()))
		}

		// Command touching credentials (~/.lark-cli) is denied at Level 1 before custom rules.
		resCred := autoApproveCheck(t, n, work, `cat ~/.lark-cli/config.json && mycli ok`)
		if resCred.decision != "deny" {
			t.Fatalf("credential redline must deny before custom allow: decision=%q reason=%q", resCred.decision, resCred.reason)
		}
	})

	t.Run("space_remote_guest_inbox_and_invalidated_node_clamp_rules_to_zero", func(t *testing.T) {
		policy := proto.CommandGatePolicy{
			Rules: []proto.CommandGateRule{
				{Name: "allow-mycli", Executable: "mycli", Action: proto.CommandGateActionAllow},
			},
		}
		assertClampedDefault := func(t *testing.T, label string, n *Node, fh *fakeHub, cwd string) {
			t.Helper()
			res := autoApproveCheck(t, n, cwd, `mycli status`)
			if res.decision == "allow" {
				t.Fatalf("%s: custom allow rule must be clamped, got decision=%q cards=%d", label, res.decision, len(fh.interactions()))
			}
		}

		// Space
		nSpace, fhSpace, homeSpace, _ := newBypassScriptPolicyTestNode(t, policy, proto.ModeDefault, false)
		spaceDir := filepath.Join(homeSpace, ".persona", "health")
		if err := os.MkdirAll(spaceDir, 0o700); err != nil {
			t.Fatal(err)
		}
		assertClampedDefault(t, "space", nSpace, fhSpace, spaceDir)

		// Remote runtime
		nRemote, fhRemote, _, workRemote := newBypassScriptPolicyTestNode(t, policy, proto.ModeDefault, false)
		nRemote.gates().markRemote(testThread)
		assertClampedDefault(t, "remote", nRemote, fhRemote, workRemote)

		// Guest
		nGuest, fhGuest, _, workGuest := newBypassScriptPolicyTestNode(t, policy, proto.ModeDefault, false)
		st, _ := nGuest.state.get(testThread)
		st.Guest = []string{"kb_search"}
		nGuest.state.put(testThread, st)
		assertClampedDefault(t, "guest", nGuest, fhGuest, workGuest)

		// Inbox
		nInbox, fhInbox, _, workInbox := newBypassScriptPolicyTestNode(t, policy, proto.ModeDefault, false)
		nInbox.procs[testThread].origin = originInbox
		assertClampedDefault(t, "inbox", nInbox, fhInbox, workInbox)

		// Invalidated gate cache fails closed
		nInv, fhInv, _, workInv := newBypassScriptPolicyTestNode(t, policy, proto.ModeBypass, false)
		nInv.peer = nil
		if _, err := nInv.invalidateAssistantLark(context.Background(), buswire.None{}); err != nil {
			t.Fatal(err)
		}
		resInv := autoApproveCheck(t, nInv, workInv, dynamicConnectorAttack)
		if resInv.decision != "deny" || len(fhInv.interactions()) != 0 {
			t.Fatalf("invalidated node must fail closed to deny, got decision=%q cards=%d", resInv.decision, len(fhInv.interactions()))
		}
	})
}

func TestCustomRulesThreeEngines(t *testing.T) {
	needsLarkGate(t)

	const dynamicConnectorAttack = `mycli ok; "$CMD" im +messages-send --chat-id example --text hi`

	rulesPolicy := proto.CommandGatePolicy{
		FullAccessAutoApprove: true,
		Rules: []proto.CommandGateRule{
			{
				Name:   "deny-force-push",
				Prefix: []string{"git", "push", "--force"},
				Action: proto.CommandGateActionDeny,
				Reason: "Force push denied by rule.",
			},
			{
				Name:       "confirm-kube",
				Executable: "kubectl",
				Regex:      `\bapply\b`,
				Action:     proto.CommandGateActionConfirm,
				Reason:     "Confirm cluster apply.",
			},
			{
				Name:   "allow-mycli",
				Regex:  `mycli(\.js)?\b`,
				Action: proto.CommandGateActionAllow,
			},
		},
	}

	// Policy without full_access_auto_approve to test dynamic attack fail-closed in default & bypass across all 3 engines.
	allowOnlyPolicy := proto.CommandGatePolicy{
		Rules: []proto.CommandGateRule{
			{Name: "allow-mycli", Regex: `mycli(\.js)?\b`, Action: proto.CommandGateActionAllow},
		},
	}

	t.Run("claude_code_handleHook", func(t *testing.T) {
		n, fh, _, work := newBypassScriptPolicyTestNode(t, rulesPolicy, proto.ModeBypass, false)
		fh.answer = func(proto.Interaction) proto.Resolution {
			yes := true
			return proto.Resolution{Allow: &yes}
		}

		callHook := func(target *Node, cwd, cmd string) (map[string]any, error) {
			rawInput, _ := json.Marshal(map[string]string{"command": cmd})
			raw, _ := json.Marshal(hookInput{
				HookEventName: "PreToolUse",
				SessionID:     testThread,
				Cwd:           cwd,
				ToolName:      "Bash",
				ToolUseID:     "tu-1",
				ToolInput:     rawInput,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			out, err := target.handleHook(ctx, sockRequest{Input: raw, Attempt: "a1"})
			if out == nil {
				return nil, err
			}
			m, _ := out.(map[string]any)
			return m, err
		}

		// 1. Custom deny (direct and const-var) blocks with reason and 0 cards.
		for _, cmd := range []string{`git push --force origin main`, `F=--force; git push "$F" origin main`} {
			out, err := callHook(n, work, cmd)
			if err != nil {
				t.Fatal(err)
			}
			hso, _ := out["hookSpecificOutput"].(map[string]any)
			if hso["permissionDecision"] != "deny" || hso["permissionDecisionReason"] != "Force push denied by rule." || len(fh.interactions()) != 0 {
				t.Fatalf("claude deny (%q): out=%+v cards=%d", cmd, out, len(fh.interactions()))
			}
		}

		// 2. Custom confirm opens 1 card even with full_access_auto_approve=true.
		out, err := callHook(n, work, `kubectl apply -f app.yaml`)
		if err != nil {
			t.Fatal(err)
		}
		hso, _ := out["hookSpecificOutput"].(map[string]any)
		if hso["permissionDecision"] != "allow" || len(fh.interactions()) != 1 {
			t.Fatalf("claude confirm: out=%+v cards=%d", out, len(fh.interactions()))
		}

		// 3. Static allow in bypass returns nil (empty hook decision -> bypass executes with 0 new cards).
		out, err = callHook(n, work, `node /opt/tools/mycli.js inspect item1`)
		if err != nil {
			t.Fatal(err)
		}
		if out != nil || len(fh.interactions()) != 1 {
			t.Fatalf("claude bypass static allow: out=%+v cards=%d, want nil and no new card", out, len(fh.interactions()))
		}

		// 4. Static allow in default mode returns explicit PreToolUse permissionDecision=allow.
		n.persistModes(testThread, proto.ModeDefault, "")
		out, err = callHook(n, work, `mycli status`)
		if err != nil {
			t.Fatal(err)
		}
		hso, _ = out["hookSpecificOutput"].(map[string]any)
		if hso["permissionDecision"] != "allow" || len(fh.interactions()) != 1 {
			t.Fatalf("claude default allow: out=%+v cards=%d", out, len(fh.interactions()))
		}

		// 5. P0 regression: dynamic command attack MUST fail closed and open a card in default & bypass.
		for _, mode := range []string{proto.ModeDefault, proto.ModeBypass} {
			nAtk, fhAtk, _, workAtk := newBypassScriptPolicyTestNode(t, allowOnlyPolicy, mode, false)
			fhAtk.answer = func(proto.Interaction) proto.Resolution {
				no := false
				return proto.Resolution{Allow: &no}
			}
			out, err = callHook(nAtk, workAtk, dynamicConnectorAttack)
			if err != nil {
				t.Fatal(err)
			}
			hso, _ = out["hookSpecificOutput"].(map[string]any)
			if hso["permissionDecision"] != "deny" || len(fhAtk.interactions()) != 1 {
				t.Fatalf("claude dynamic attack (mode=%s): out=%+v cards=%d, want 1 card", mode, out, len(fhAtk.interactions()))
			}
		}
	})

	t.Run("antigravity_runtimeAssistantCommandGate", func(t *testing.T) {
		n, hub := runtimeNode(t)
		assistantHub(hub)
		cwd := prepareRuntimeAssistantEnvironment(t, n, false)
		const sid = "agy-11111111-2222-4333-8444-666666666666"
		hello := agyCompanionHello()
		hello["caps"].(map[string]any)["assistant_environment"] = true
		host := dialRuntime(t, n, hello)
		host.mu.Lock()
		host.answer = func(method string, raw json.RawMessage) (any, error) {
			switch method {
			case "session.start":
				return map[string]any{"session": proto.Session{
					SessionID: sid, Cwd: cwd, Status: proto.StatusIdle, PermissionMode: proto.ModeBypass,
				}}, nil
			case "session.modes":
				var p runtimeCallParams
				if err := json.Unmarshal(raw, &p); err != nil {
					return nil, err
				}
				return map[string]string{"permission_mode": p.PermissionMode}, nil
			}
			return map[string]bool{"ok": true}, nil
		}
		host.mu.Unlock()
		if _, err := nodeCall(t, n, "assistant.send", map[string]any{
			"launcher": agyAgent, "cwd": cwd, "text": "start", "permission_mode": proto.ModeBypass,
		}); err != nil {
			t.Fatal(err)
		}
		if err := host.peer.Notify("runtime.sessions", map[string]any{"sessions": []proto.Session{
			{SessionID: sid, Cwd: cwd, Status: proto.StatusIdle, PermissionMode: proto.ModeBypass},
		}}); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "runtime row bypass", func() bool {
			row, _, ok := n.runtimes.rowOf(sid)
			return ok && row.PermissionMode == proto.ModeBypass
		})

		setPolicy := func(p proto.CommandGatePolicy) {
			n.mu.Lock()
			n.larkCfg = proto.AssistantLark{Policy: p}
			n.larkCfgAt = time.Now().Add(time.Hour)
			n.larkCfgInvalid = false
			n.mu.Unlock()
		}
		setPolicy(rulesPolicy)
		hub.mu.Lock()
		hub.resolve = func(proto.Interaction) proto.Resolution {
			return proto.Resolution{Allow: proto.Bool(true)}
		}
		hub.mu.Unlock()

		askAgy := func(mode, cmd string) (proto.Resolution, int) {
			t.Helper()
			hub.mu.Lock()
			hub.asked = nil
			hub.mu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ix := map[string]any{
				"kind":            proto.IxPermission,
				"session_id":      sid,
				"tool_name":       "Bash",
				"tool_use_id":     t.Name(),
				"permission_mode": mode,
				"tool_input":      map[string]string{"command": cmd},
			}
			var res proto.Resolution
			if err := host.peer.Call(ctx, "interaction.create", map[string]any{"interaction": ix}, &res); err != nil {
				t.Fatal(err)
			}
			hub.mu.Lock()
			cards := len(hub.asked)
			hub.mu.Unlock()
			return res, cards
		}

		// 1. Custom deny returns Allow=false, Reason=gate_rule, Message=rule reason, 0 cards.
		res, cards := askAgy(proto.ModeBypass, `F=--force; git push "$F" origin main`)
		if cards != 0 || res.Allow == nil || *res.Allow || res.Reason != "gate_rule" || res.Message != "Force push denied by rule." {
			t.Fatalf("agy deny: res=%+v cards=%d", res, cards)
		}

		// 2. Custom confirm opens 1 card even with full_access_auto_approve=true.
		res, cards = askAgy(proto.ModeBypass, `kubectl apply -f app.yaml`)
		if cards != 1 || res.Allow == nil || !*res.Allow {
			t.Fatalf("agy confirm: res=%+v cards=%d", res, cards)
		}

		// 3. Static custom allow lets clean mycli command through in bypass with 0 cards.
		res, cards = askAgy(proto.ModeBypass, `node /opt/tools/mycli.js inspect item1`)
		if cards != 0 || res.Allow == nil || !*res.Allow {
			t.Fatalf("agy static allow: res=%+v cards=%d", res, cards)
		}

		// 4. Static custom allow in default mode returns Allow=true with 0 cards.
		if _, err := nodeCall(t, n, "session.modes", map[string]string{"session_id": sid, "permission_mode": proto.ModeDefault}); err != nil {
			t.Fatal(err)
		}
		res, cards = askAgy(proto.ModeDefault, `mycli status`)
		if cards != 0 || res.Allow == nil || !*res.Allow {
			t.Fatalf("agy default allow: res=%+v cards=%d", res, cards)
		}

		// 5. P0 regression: dynamic command attack MUST fail closed and open 1 card in both default and bypass.
		setPolicy(allowOnlyPolicy)
		res, cards = askAgy(proto.ModeDefault, dynamicConnectorAttack)
		if cards != 1 {
			t.Fatalf("agy default dynamic attack: cards=%d, want 1", cards)
		}
		if _, err := nodeCall(t, n, "session.modes", map[string]string{"session_id": sid, "permission_mode": proto.ModeBypass}); err != nil {
			t.Fatal(err)
		}
		res, cards = askAgy(proto.ModeBypass, dynamicConnectorAttack)
		if cards != 1 {
			t.Fatalf("agy bypass dynamic attack: cards=%d, want 1", cards)
		}
	})

	t.Run("codex_assistant_codex_approve", func(t *testing.T) {
		n := codexTestNode(t)
		fh := withFakeHub(t, n)
		cwd := t.TempDir()
		p, c, f := newFakeCodex(t, n, cwd)
		p.id = testThread
		c.threadID = testThread
		n.procs[testThread] = p
		cfg := olCfg()
		cfg.Policy = rulesPolicy
		n.larkCfg, n.larkCfgAt = cfg, time.Now().Add(time.Hour)
		n.noteModes(testThread, proto.ModeBypass, "")
		fh.answer = func(proto.Interaction) proto.Resolution {
			yes := true
			return proto.Resolution{Allow: &yes}
		}

		// 1. Custom deny (const-var) declines with 0 cards.
		resDeny := f.request(1, "item/commandExecution/requestApproval", map[string]any{
			"threadId": testThread, "itemId": "call_deny", "command": `F=--force; git push "$F" origin main`, "cwd": cwd,
		})
		if resDeny["decision"] != "decline" || len(fh.interactions()) != 0 {
			t.Fatalf("codex deny: res=%v cards=%d", resDeny, len(fh.interactions()))
		}

		// 2. Custom confirm raises 1 card even under full_access_auto_approve=true.
		resConfirm := f.request(2, "item/commandExecution/requestApproval", map[string]any{
			"threadId": testThread, "itemId": "call_confirm", "command": `kubectl apply -f app.yaml`, "cwd": cwd,
		})
		if resConfirm["decision"] != "accept" || len(fh.interactions()) != 1 {
			t.Fatalf("codex confirm: res=%v cards=%d", resConfirm, len(fh.interactions()))
		}

		// 3. Static custom allow accepts clean mycli call with 0 new cards.
		resAllow := f.request(3, "item/commandExecution/requestApproval", map[string]any{
			"threadId": testThread, "itemId": "call_allow", "command": `node /opt/tools/mycli.js inspect item1`, "cwd": cwd,
		})
		if resAllow["decision"] != "accept" || len(fh.interactions()) != 1 {
			t.Fatalf("codex bypass static allow: res=%v cards=%d", resAllow, len(fh.interactions()))
		}

		// 4. Static custom allow in default mode accepts with 0 new cards.
		n.noteModes(testThread, proto.ModeDefault, "")
		resDefaultAllow := f.request(4, "item/commandExecution/requestApproval", map[string]any{
			"threadId": testThread, "itemId": "call_default_allow", "command": `mycli status`, "cwd": cwd,
		})
		if resDefaultAllow["decision"] != "accept" || len(fh.interactions()) != 1 {
			t.Fatalf("codex default allow: res=%v cards=%d", resDefaultAllow, len(fh.interactions()))
		}

		// 5. P0 regression: dynamic command attack MUST fail closed and open a card in default & bypass.
		cfgAllow := olCfg()
		cfgAllow.Policy = allowOnlyPolicy
		n.mu.Lock()
		n.larkCfg = cfgAllow
		n.mu.Unlock()
		fh.answer = func(proto.Interaction) proto.Resolution {
			no := false
			return proto.Resolution{Allow: &no}
		}
		resAtkDef := f.request(5, "item/commandExecution/requestApproval", map[string]any{
			"threadId": testThread, "itemId": "call_atk_def", "command": dynamicConnectorAttack, "cwd": cwd,
		})
		if resAtkDef["decision"] != "decline" || len(fh.interactions()) != 2 {
			t.Fatalf("codex default dynamic attack: res=%v cards=%d, want decline and 2nd card", resAtkDef, len(fh.interactions()))
		}
		n.noteModes(testThread, proto.ModeBypass, "")
		resAtkByp := f.request(6, "item/commandExecution/requestApproval", map[string]any{
			"threadId": testThread, "itemId": "call_atk_byp", "command": dynamicConnectorAttack, "cwd": cwd,
		})
		if resAtkByp["decision"] != "decline" || len(fh.interactions()) != 3 {
			t.Fatalf("codex bypass dynamic attack: res=%v cards=%d, want decline and 3rd card", resAtkByp, len(fh.interactions()))
		}
	})
}
