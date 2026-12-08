package kbwire

import (
	"time"

	"github.com/nwverse/persona/server/internal/wireids"
)

// LessonKind is what a lesson taught: one of the knowledge base's lesson kinds (kb.LessonKinds).
type LessonKind string

// FoundLesson is one tidied lesson the retrospective model returned for a finished to-do, as the assistant hands it to
// the knowledge base (kb.PlanLessons). SameAs is the id of a lesson it repeats, or "".
type FoundLesson struct {
	Kind   LessonKind
	Text   string
	SameAs string
}

// AcceptedDecision is one decision a supervisor-accepted task recorded.
type AcceptedDecision struct {
	Question string
	Choice   string
	Reason   string
}

// AcceptedOutcome is a supervisor-accepted task's outcome, as the assistant hands it to the knowledge base for
// append-only settlement into a project's memory.jsonl (kb.Engine.SettleAcceptedProjectMemory). Agent is the session
// that reported it; RecordedAt zero means now.
type AcceptedOutcome struct {
	TodoID     wireids.TodoID
	Agent      string
	DoneAt     time.Time
	Outcome    string
	Links      []string
	Decisions  []AcceptedDecision
	Pitfalls   []string
	RecordedAt time.Time
}
