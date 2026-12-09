package dispatchcap

import "strings"

// PlanCapability names the explicit "plan" capability request. It is not a fourth privilege level: it means a
// workspace ceiling with a mandatory initial plan phase, so ExitPlanMode may be submitted and approval continues at
// workspace authority. The canonical level persisted on the launch is therefore "workspace" and the initial legacy
// permission mode is "plan".
const PlanCapability = "plan"

// IsPlanCapability reports whether raw names the explicit plan capability (case-insensitive, surrounding space
// ignored). It does not treat a legacy permission mode as a capability request.
func IsPlanCapability(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), PlanCapability)
}

// ReadonlyIntent is the single interpretation of a task/start's three spellings. readonly and capability=readonly are
// always restrictive. A bare permission mode "plan" remains the legacy read-only intent, but capability=plan is the
// distinct workspace-plus-plan posture and must never be folded into readonly. An explicit workspace/full capability
// with plan mode likewise keeps its requested ceiling.
func ReadonlyIntent(readonly bool, permission, capability string) bool {
	if readonly || strings.EqualFold(strings.TrimSpace(capability), "readonly") {
		return true
	}
	return strings.TrimSpace(permission) == "plan" && !IsPlanCapability(capability) && !NamedWriteCapability(capability)
}

// NamedWriteCapability reports whether capability explicitly names a ceiling above readonly.
func NamedWriteCapability(capability string) bool {
	switch strings.ToLower(strings.TrimSpace(capability)) {
	case "workspace", "full", PlanCapability:
		return true
	}
	return false
}

// CeilingRank orders the three canonical levels. It returns -1 for an unknown level; callers fail closed rather than
// treating an unreadable record as full.
func CeilingRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "readonly":
		return 0
	case "workspace":
		return 1
	case "full":
		return 2
	default:
		return -1
	}
}

// Covers reports whether ceiling permits requested. Plan asks for a workspace ceiling. Unknown values do not cover.
func Covers(ceiling, requested string) bool {
	c, r := CeilingRank(ceiling), CeilingRank(requested)
	if IsPlanCapability(requested) {
		r = CeilingRank("workspace")
	}
	return c >= 0 && r >= 0 && r <= c
}

// PlanRuntimeSupported reports whether a runtime can provide the mandatory initial plan phase and submit
// ExitPlanMode. Claude Code and Codex do; the prompt-only/no-mode work agents cannot, so capability=plan must refuse
// before start there instead of silently becoming an ordinary writable launch.
func PlanRuntimeSupported(runtime string) bool {
	switch strings.ToLower(strings.TrimSpace(runtime)) {
	case "agy", "pi", "cursor", "traex", "omp":
		return false
	default:
		return true
	}
}

// DisplayCapability renders the capability a receipt should name. A workspace launch that starts in plan mode is the
// explicit plan posture to the caller, even though its canonical authority remains workspace. A readonly launch keeps
// "readonly" (and usually also reports permission_mode=plan).
func DisplayCapability(capability, deliveredMode string) string {
	if IsPlanCapability(capability) {
		return PlanCapability
	}
	if strings.TrimSpace(capability) == "workspace" && strings.TrimSpace(deliveredMode) == "plan" {
		return PlanCapability
	}
	return strings.TrimSpace(capability)
}
