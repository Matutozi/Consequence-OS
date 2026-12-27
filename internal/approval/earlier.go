package approval

import (
	"context"
	"time"

	"github.com/matutozi/consequence-os/internal/audit"
	"github.com/matutozi/consequence-os/internal/policy"
)

// History is the part of the store that lists audit entries. When the
// service's Auditor is also a History, as every store is, approvers are
// warned about earlier attempts at the same call.
type History interface {
	ListAudit(ctx context.Context, f audit.Filter) ([]audit.Entry, error)
}

// Attempt is an earlier try at the same call (same agent, tool and
// arguments) that may have happened, though nobody knows.
type Attempt struct {
	ApprovalID string // empty when a rule allowed it
	ReceiptID  string // empty when it carried none
	At         time.Time
	// Recorded means its outcome was recorded, as unknown. Otherwise it
	// has no second entry: it is still running, or writing one failed, or
	// it was sent before outcomes were recorded.
	Recorded bool
}

// Name is what the audit log calls the attempt by.
func (a Attempt) Name() string {
	switch {
	case a.ApprovalID != "":
		return "approval " + a.ApprovalID
	case a.ReceiptID != "":
		return "receipt " + a.ReceiptID
	}
	return "sent " + a.At.UTC().Format(time.RFC3339)
}

// EarlierAttempts returns the attempts at a's call, other than through a
// itself, that may have happened, newest first. It reads the newest
// audit.MaxLimit entries about the call.
func (s *Service) EarlierAttempts(ctx context.Context, a Approval) ([]Attempt, error) {
	history, ok := s.audit.(History)
	if !ok || policy.IsRead(a.Tool) { // outcomes are recorded for tool calls only
		return nil, nil
	}
	entries, err := history.ListAudit(ctx, audit.Filter{AgentID: a.AgentID, Tool: a.Tool, ParamsHash: a.ParamsHash, Limit: audit.MaxLimit})
	if err != nil {
		return nil, err
	}
	// An attempt's entries share its receipt or, over stdio, its approval.
	// Those with neither can't be told apart, so they are counted: more
	// sent than settled means at least one isn't known.
	type tally struct {
		attempt Attempt // the newest one sent
		open    int     // sent, less those known to have succeeded or not been done
		sent    bool
	}
	tallies := map[string]*tally{}
	var order []string
	for _, e := range entries {
		if e.ApprovalID == a.ID {
			continue
		}
		key := e.ReceiptID
		if key == "" {
			key = e.ApprovalID
		}
		t := tallies[key]
		if t == nil {
			t = &tally{}
			tallies[key] = t
			order = append(order, key)
		}
		switch e.Outcome {
		case audit.OutcomeForwarded, audit.OutcomeObserved:
			t.open++
			if !t.sent {
				t.sent = true
				t.attempt.ApprovalID, t.attempt.ReceiptID, t.attempt.At = e.ApprovalID, e.ReceiptID, e.Time
			}
		case audit.OutcomeSucceeded, audit.OutcomeNotDone:
			t.open--
		case audit.OutcomeUnknown:
			t.attempt.Recorded = true
		}
	}
	var out []Attempt
	for _, key := range order {
		if t := tallies[key]; t.sent && t.open > 0 {
			out = append(out, t.attempt)
		}
	}
	return out, nil
}
