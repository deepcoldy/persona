package node

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// projectPlansDirectory keeps a plan-mode Agent's plan files inside the project it works in instead of the user's
// global ~/.claude/plans directory. Claude Code resolves plansDirectory relative to the project root and accepts it
// from --settings (verified against the settings reference); a path outside the root is rejected by Claude Code.
const projectPlansDirectory = ".persona/plans"

// prepareProjectPlansDirectory creates the session-local plan directory and ignores its contents in Git, so moving
// the files out of the user's global home directory does not leave untracked plan files in the project's status.
func (n *Node) prepareProjectPlansDirectory(cwd string) {
	if cwd == "" {
		return
	}
	dir := filepath.Join(cwd, filepath.FromSlash(projectPlansDirectory))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		n.logf("plan settings: create %s in %s: %v", projectPlansDirectory, cwd, err)
		return
	}
	ignore := filepath.Join(dir, ".gitignore")
	if _, err := os.Stat(ignore); os.IsNotExist(err) {
		if err := os.WriteFile(ignore, []byte("*\n"), 0o600); err != nil {
			n.logf("plan settings: ignore %s: %v", ignore, err)
		}
	}
}

// projectPlansSettings returns the existing settings (a path or inline JSON) with plansDirectory added, as inline JSON
// so the user's own settings file is never modified. If the existing value cannot be read or parsed it is returned
// unchanged rather than dropping hooks or gateway configuration; older Claude Code versions that do not know the key
// keep their upstream default, which is stated in the delivery notes.
func (n *Node) projectPlansSettings(settings string) string {
	values := map[string]any{}
	trimmed := strings.TrimSpace(settings)
	switch {
	case trimmed == "":
	case strings.HasPrefix(trimmed, "{"):
		if json.Unmarshal([]byte(trimmed), &values) != nil {
			return settings
		}
	default:
		raw, err := os.ReadFile(settings)
		if err != nil || json.Unmarshal(raw, &values) != nil {
			if n != nil {
				n.logf("plan settings: cannot merge %s, leaving it unchanged", settings)
			}
			return settings
		}
	}
	if values == nil {
		values = map[string]any{}
	}
	values["plansDirectory"] = projectPlansDirectory
	raw, err := json.Marshal(values)
	if err != nil {
		return settings
	}
	return string(raw)
}
