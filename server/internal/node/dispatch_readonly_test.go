package node

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDispatchReadonlyPreToolExecutionGuard(t *testing.T) {
	n := codexTestNode(t)
	const sid = "readonly-dispatch-1"
	n.state.put(sid, sessionState{Launcher: "claude", Cwd: "/work/repo", DispatchReadonly: true})
	check := func(tool, command string, wantBlocked bool) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"command": command})
		in := hookInput{HookEventName: "PreToolUse", SessionID: sid, ToolName: tool, Cwd: "/work/repo", ToolInput: raw}
		decision, blocked := n.dispatchReadonlyDecision(context.Background(), in)
		if blocked != wantBlocked {
			t.Fatalf("%s %q blocked = %v, want %v (decision=%v)", tool, command, blocked, wantBlocked, decision)
		}
		if blocked && decision == nil {
			t.Fatalf("%s refusal returned no hook decision", tool)
		}
	}
	check("Bash", "echo x > /work/repo/out.txt", true)
	check("Bash", "cat input.txt >> /work/repo/out.txt", true)
	check("Bash", "git status", false)
	check("Write", "", true)
	check("Edit", "", true)
	check("PowerShell", "Get-ChildItem", true)
	check("Read", "", false)

	n.state.update(sid, func(v *sessionState) bool { v.DispatchReadonly = false; return true })
	check("Bash", "echo x > /work/repo/out.txt", false)
}

func TestProjectPlansSettingsMergesWithoutTouchingUserFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	original := []byte(`{"model":"keep","hooks":{"PreToolUse":[]}}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	var n *Node
	merged := n.projectPlansSettings(path)
	var got map[string]any
	if err := json.Unmarshal([]byte(merged), &got); err != nil {
		t.Fatalf("merged settings are not JSON: %v", err)
	}
	if got["plansDirectory"] != ".persona/plans" || got["model"] != "keep" {
		t.Fatalf("merged = %#v", got)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != string(original) {
		t.Fatalf("source settings file changed: %q %v", raw, err)
	}
	inline := n.projectPlansSettings(`{"model":"inline"}`)
	if err := json.Unmarshal([]byte(inline), &got); err != nil || got["plansDirectory"] != ".persona/plans" || got["model"] != "inline" {
		t.Fatalf("inline merge = %q, %v", inline, err)
	}
}

func TestPrepareProjectPlansDirectoryIgnoresPlanFiles(t *testing.T) {
	n := codexTestNode(t)
	cwd := t.TempDir()
	n.prepareProjectPlansDirectory(cwd)
	raw, err := os.ReadFile(filepath.Join(cwd, ".persona", "plans", ".gitignore"))
	if err != nil || string(raw) != "*\n" {
		t.Fatalf("plans .gitignore = %q, %v", raw, err)
	}
}
