package node

import (
	"context"

	"github.com/nwverse/persona/server/internal/assistant/readonlycmd"
	"github.com/nwverse/persona/server/internal/i18n"
)

// dispatchReadonlyDecision enforces the hub-resolved readonly capability before a tool executes. The legacy
// permission mode is deliberately not consulted: a readonly Claude task can run in bypassPermissions or have an
// Always-allow rule, in which case Claude Code may never raise PermissionRequest and the hub's card policy cannot run.
// Only provably read-only Bash inspection passes; every mutating built-in tool and PowerShell fails closed. Other
// tools keep their ordinary permission/card route.
func (n *Node) dispatchReadonlyDecision(ctx context.Context, in hookInput) (any, bool) {
	if in.HookEventName != "PreToolUse" || in.SessionID == "" {
		return nil, false
	}
	st, ok := n.state.get(in.SessionID)
	if !ok || !st.DispatchReadonly {
		return nil, false
	}
	cwd := in.Cwd
	if cwd == "" {
		cwd = st.Cwd
	}
	deny := false
	switch in.ToolName {
	case "Bash":
		deny = !readonlycmd.Safe(in.ToolInput, cwd)
	case "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "ExitPlanMode":
		deny = true
	default:
		return nil, false
	}
	if !deny {
		return nil, false
	}
	reason := i18n.T(i18n.From(ctx), "node-dispatch-readonly.write_denied", nil)
	n.logf("refused %s for readonly dispatch %s before execution", in.ToolName, short(in.SessionID))
	return preToolDecision("deny", reason), true
}
