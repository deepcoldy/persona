package node

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// The per-machine switch of the 1Password CLI guard (#25340): node.configure op_guard false keeps a marker under the
// node's op-guard directory, and while it is there no layer of the guard applies.

func withOpGuardOS(t *testing.T, guard, gate string) {
	t.Helper()
	oldGuard, oldGate := opGuardOS, opGateOS
	opGuardOS, opGateOS = guard, gate
	t.Cleanup(func() { opGuardOS, opGateOS = oldGuard, oldGate })
}

func hasEnvKey(env []string, key string) bool {
	return slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, key+"=") })
}

// By default (no marker) every layer applies: the environment, the shim on PATH, the inline prefix and the gate.
func TestOpGuardOnByDefault(t *testing.T) {
	withOpGuardOS(t, "darwin", "darwin")
	t.Setenv(opServiceAccountEnv, "")
	nodeDir := t.TempDir()

	if opGuardAllowed(nodeDir) || !opGuardActive(nodeDir) {
		t.Fatalf("a node never told: allowed %t, active %t; want the guard on", opGuardAllowed(nodeDir), opGuardActive(nodeDir))
	}
	env := withOpGuardEnv([]string{"PATH=/usr/bin:/bin"}, nodeDir)
	if !slices.Contains(env, opBiometricUnlockEnv+"=false") || !slices.Contains(env, opConfigDirEnv+"="+opGuardConfigDir(nodeDir)) {
		t.Fatalf("guard variables missing: %v", env)
	}
	if got := envValue(env, "PATH"); !strings.HasPrefix(got, opGuardBinDir(nodeDir)+string(os.PathListSeparator)) {
		t.Fatalf("PATH = %q, want the shim directory first", got)
	}
	if got := startShellEnvFor(nodeDir); !hasEnvKey(got, opBiometricUnlockEnv) || !hasEnvKey(got, opConfigDirEnv) {
		t.Fatalf("start tab environment lacks the guard: %v", got)
	}
	if p := opGuardCommandPrefix(nodeDir, shellQuote, false); !strings.Contains(p, opBiometricUnlockEnv+"=false") ||
		!strings.Contains(p, "PATH=") {
		t.Fatalf("inline prefix = %q, want the guard", p)
	}
	if _, err := os.Stat(opGuardShimPath(nodeDir)); err != nil {
		t.Fatalf("shim not written: %v", err)
	}
	if why := opBashVerdictOn(nodeDir, "op vault list"); why == "" {
		t.Fatal("the PreToolUse gate let op vault list through with the guard on")
	}
}

// Off on this machine: no environment, no shim on PATH, no inline prefix, and the gate lets op through. On again
// restores every layer. A user's own OP_CONFIG_DIR / PATH are left as they were.
func TestOpGuardSwitchOffAndOn(t *testing.T) {
	withOpGuardOS(t, "darwin", "darwin")
	t.Setenv(opServiceAccountEnv, "")
	n, _ := testNode(t)
	nodeDir := n.dir

	n.setOpGuard(false)
	if !opGuardAllowed(nodeDir) || opGuardActive(nodeDir) {
		t.Fatalf("after op_guard false: allowed %t, active %t", opGuardAllowed(nodeDir), opGuardActive(nodeDir))
	}
	if fi, err := os.Stat(opGuardAllowPath(nodeDir)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("marker: %v %v", fi, err)
	}
	in := []string{"PATH=/usr/bin:/bin", opConfigDirEnv + "=/home/me/.config/op"}
	if got := withOpGuardEnv(in, nodeDir); !slices.Equal(got, in) {
		t.Fatalf("withOpGuardEnv changed the environment with the guard off: %v", got)
	}
	if got := opGuardEnvList(nodeDir); got != nil {
		t.Fatalf("opGuardEnvList = %v, want none", got)
	}
	if got := startShellEnvFor(nodeDir); hasEnvKey(got, opBiometricUnlockEnv) || hasEnvKey(got, opConfigDirEnv) {
		t.Fatalf("start tab environment still guarded: %v", got)
	}
	if p := opGuardCommandPrefix(nodeDir, shellQuote, false); p != "" {
		t.Fatalf("inline prefix = %q, want none", p)
	}
	if why := opBashVerdictOn(nodeDir, "op vault list && op read op://v/i/f"); why != "" {
		t.Fatalf("the gate refused op with the guard off: %s", why)
	}
	if why := opBashVerdict("op vault list"); why == "" {
		t.Fatal("opBashVerdict itself must stay strict (the Lark inbox read-only fast path uses it)")
	}

	n.setOpGuard(false) // again: no change
	if !opGuardAllowed(nodeDir) {
		t.Fatal("a repeated op_guard false lost the marker")
	}
	n.setOpGuard(true)
	if opGuardAllowed(nodeDir) || !opGuardActive(nodeDir) {
		t.Fatal("op_guard true did not restore the guard")
	}
	if got := withOpGuardEnv(nil, nodeDir); !slices.Contains(got, opBiometricUnlockEnv+"=false") {
		t.Fatalf("guard variables missing after op_guard true: %v", got)
	}
	if why := opBashVerdictOn(nodeDir, "op vault list"); why == "" {
		t.Fatal("the gate let op through after op_guard true")
	}
}

// Only a regular file is the marker: a directory or a link in its place keeps the guard on, and turning the guard off
// replaces it with the file.
func TestOpGuardMarkerMustBeRegularFile(t *testing.T) {
	withOpGuardOS(t, "darwin", "darwin")
	nodeDir := t.TempDir()
	if err := os.MkdirAll(opGuardAllowPath(nodeDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if opGuardAllowed(nodeDir) {
		t.Fatal("a directory counted as the marker")
	}
	if err := os.Remove(opGuardAllowPath(nodeDir)); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, opGuardAllowPath(nodeDir)); err != nil {
		t.Fatal(err)
	}
	if opGuardAllowed(nodeDir) {
		t.Fatal("a link counted as the marker")
	}
	if err := setOpGuardAllowed(nodeDir, true); err != nil {
		t.Fatal(err)
	}
	if !opGuardAllowed(nodeDir) {
		t.Fatal("turning the guard off did not replace the link with the marker")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("the link's target was touched: %v", err)
	}
	if err := setOpGuardAllowed("relative/dir", true); err != nil || opGuardAllowed("relative/dir") {
		t.Fatalf("a relative node directory: %v", err)
	}
}

// node.configure carries the switch; a call that says nothing of it (an older hub, another setting) keeps the last
// choice, and the node keeps it across a restart (the marker) until the hub says again.
func TestNodeConfigureOpGuard(t *testing.T) {
	withOpGuardOS(t, "darwin", "darwin")
	n, _ := testNode(t)
	if _, err := request(t, n, "node.configure", map[string]any{"op_guard": false}); err != nil {
		t.Fatal(err)
	}
	if !opGuardAllowed(n.dir) {
		t.Fatal("node.configure op_guard false did not turn the guard off")
	}
	if _, err := request(t, n, "node.configure", map[string]any{"claude_live_replies": true}); err != nil {
		t.Fatal(err)
	}
	if !opGuardAllowed(n.dir) {
		t.Fatal("a node.configure without op_guard changed it")
	}
	// A new node process on the same directory, before the hub's word: the owner's choice stands.
	if err := writeGeneratedFiles(n.dir, nil); err != nil {
		t.Fatal(err)
	}
	if !opGuardAllowed(n.dir) {
		t.Fatal("writing the generated config at startup dropped the owner's choice")
	}
	if _, err := request(t, n, "node.configure", map[string]any{"op_guard": true}); err != nil {
		t.Fatal(err)
	}
	if opGuardAllowed(n.dir) {
		t.Fatal("node.configure op_guard true did not turn the guard on")
	}
}

// The Claude Code PreToolUse hook (in the node) follows the switch at once.
func TestOpGuardSwitchReachesPreToolUseHook(t *testing.T) {
	withOpGuardOS(t, "darwin", "darwin")
	t.Setenv(opServiceAccountEnv, "")
	n := codexTestNode(t)
	withFakeHub(t, n)
	const agent = "44444444-4444-4444-8444-444444444444"
	hook := func(command string) string {
		t.Helper()
		input, _ := json.Marshal(map[string]string{"command": command})
		raw, _ := json.Marshal(hookInput{HookEventName: "PreToolUse", SessionID: agent, ToolName: "Bash", ToolUseID: "toolu_1",
			ToolInput: input})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := n.handleHook(ctx, sockRequest{Input: raw, Attempt: "a1"})
		if err != nil {
			t.Fatal(err)
		}
		if out == nil {
			return ""
		}
		b, _ := json.Marshal(out)
		return string(b)
	}
	if out := hook("op vault list"); !strings.Contains(out, `"permissionDecision":"deny"`) || !strings.Contains(out, "1Password") {
		t.Fatalf("guard on: op vault list must be denied: %s", out)
	}
	n.setOpGuard(false)
	if out := hook("op vault list"); strings.Contains(out, "1Password CLI") || strings.Contains(out, "could not follow") {
		t.Fatalf("guard off: the op gate still refused: %s", out)
	}
	n.setOpGuard(true)
	if out := hook("op vault list"); !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("guard back on: op vault list must be denied again: %s", out)
	}
}

// A session started while the guard was on keeps the shim on its PATH and the guard variables in its environment;
// once the owner turns the guard off, the shim hands every call to the real op without the guard's variables (a
// user's own OP_CONFIG_DIR stays), and on again it refuses again.
func TestOpGuardShimFollowsSwitchInRunningSession(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh shim")
	}
	withOpGuardOS(t, runtime.GOOS, runtime.GOOS)
	nodeDir := t.TempDir()
	if err := ensureOpGuard(nodeDir); err != nil {
		t.Fatal(err)
	}
	realBin := t.TempDir()
	fakeProgram(t, filepath.Join(realBin, "op"), `
printf 'ARGS=%s|BIO=%s|CFG=%s\n' "$*" "${OP_BIOMETRIC_UNLOCK_ENABLED-unset}" "${OP_CONFIG_DIR-unset}"
`)
	guarded := withOpGuardEnv([]string{"HOME=" + t.TempDir(), "PATH=" + realBin + ":/usr/bin:/bin"}, nodeDir)
	run := func(env []string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command("op", args...)
		cmd.Env = env
		cmd.Path = opGuardShimPath(nodeDir) // what `op` resolves to on this PATH
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	if out, err := run(guarded, "vault", "list"); err == nil || !strings.Contains(out, "Refused") {
		t.Fatalf("guard on: shim must refuse: %v %s", err, out)
	}
	if err := setOpGuardAllowed(nodeDir, true); err != nil {
		t.Fatal(err)
	}
	out, err := run(guarded, "vault", "list")
	if err != nil || !strings.Contains(out, "ARGS=vault list|BIO=unset|CFG=unset") {
		t.Fatalf("guard off: shim must hand over to the real op without the guard variables: %v %s", err, out)
	}
	own := filepath.Join(t.TempDir(), "my-op-config")
	if err := os.MkdirAll(own, 0o700); err != nil {
		t.Fatal(err)
	}
	mine := append(withoutEnv(guarded, []string{opConfigDirEnv}), opConfigDirEnv+"="+own)
	if out, err := run(mine, "whoami"); err != nil || !strings.Contains(out, "CFG="+own) {
		t.Fatalf("guard off: a user's own OP_CONFIG_DIR must stay: %v %s", err, out)
	}
	if err := setOpGuardAllowed(nodeDir, false); err != nil {
		t.Fatal(err)
	}
	if out, err := run(guarded, "read", "op://v/i/f"); err == nil || !strings.Contains(out, "Refused") {
		t.Fatalf("guard back on: shim must refuse: %v %s", err, out)
	}
}

// The switch never reaches the node's own process or its extensions: their environment has no guard either way.
func TestOpGuardSwitchLeavesNodeProcessAlone(t *testing.T) {
	withOpGuardOS(t, "darwin", "darwin")
	// The test may itself run in a session Persona started (with the guard): start from a clean environment.
	t.Setenv(opBiometricUnlockEnv, "")
	os.Unsetenv(opBiometricUnlockEnv)
	t.Setenv("PATH", "/usr/bin:/bin")
	n, _ := testNode(t)
	for _, on := range []bool{true, false} {
		n.setOpGuard(on)
		if v, ok := os.LookupEnv(opBiometricUnlockEnv); ok {
			t.Fatalf("op_guard %t set %s=%s in the node's own process", on, opBiometricUnlockEnv, v)
		}
		if strings.Contains(os.Getenv("PATH"), opGuardBinDir(n.dir)) {
			t.Fatalf("op_guard %t put the shim on the node's own PATH", on)
		}
	}
}
