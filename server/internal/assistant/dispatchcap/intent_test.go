package dispatchcap

import "testing"

func TestPlanCapabilityIsWorkspaceNotReadonly(t *testing.T) {
	cases := []struct {
		name                       string
		readonly                   bool
		permission, capability     string
		wantReadonly               bool
	}{
		{"explicit plan capability", false, "", "plan", false},
		{"explicit plan with plan mode", false, "plan", "plan", false},
		{"workspace with plan mode", false, "plan", "workspace", false},
		{"full with plan mode", false, "plan", "full", false},
		{"legacy permission plan", false, "plan", "", true},
		{"explicit readonly wins", false, "default", "readonly", true},
		{"readonly flag wins over plan", true, "default", "plan", true},
		{"ordinary writable", false, "default", "workspace", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ReadonlyIntent(tc.readonly, tc.permission, tc.capability); got != tc.wantReadonly {
				t.Fatalf("ReadonlyIntent = %v, want %v", got, tc.wantReadonly)
			}
		})
	}
}

func TestCeilingCoversAndSources(t *testing.T) {
	if !Covers("readonly", "readonly") || Covers("readonly", "workspace") || Covers("workspace", "full") {
		t.Fatal("ceiling ordering is wrong")
	}
	if !Covers("workspace", "plan") || !Covers("full", "plan") {
		t.Fatal("plan must request only a workspace ceiling")
	}
	if Covers("bogus", "workspace") || Covers("workspace", "bogus") {
		t.Fatal("unknown levels must not cover")
	}
}

func TestPlanEchoAndRuntimeSupport(t *testing.T) {
	if got := Echo("workspace", "plan"); got != " [capability=plan, permission_mode=plan]" {
		t.Fatalf("plan echo = %q", got)
	}
	if got := Echo("readonly", "plan"); got != " [capability=readonly, permission_mode=plan]" {
		t.Fatalf("readonly plan echo = %q", got)
	}
	for _, rt := range []string{"claude", "codex", "opencode"} {
		if !PlanRuntimeSupported(rt) {
			t.Errorf("%s should support a plan phase", rt)
		}
	}
	for _, rt := range []string{"agy", "pi", "cursor", "traex", "omp"} {
		if PlanRuntimeSupported(rt) {
			t.Errorf("%s must fail closed for capability=plan", rt)
		}
	}
}
