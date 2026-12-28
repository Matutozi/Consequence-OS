package approval

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/matutozi/consequence-os/internal/audit"
	"github.com/matutozi/consequence-os/internal/policy"
)

// History is the part of the store that lists audit entries. When the
// service's Auditor is also a History, as every store is, approvers are
// warned about earlier attempts at the same call or on the same subject.
type History interface {
	ListAudit(ctx context.Context, f audit.Filter) ([]audit.Entry, error)
}

// UncheckedWarning is what to tell an approver when the log couldn't be read.
const UncheckedWarning = "couldn't check for an earlier attempt at this call, so it may already have happened. Check before you approve."

// Attempt is an earlier try that may have happened, though nobody knows: at
// the same call (same agent, tool and arguments), or at another call to the
// tool by one of the owner's agents that acts on the same subject.
type Attempt struct {
	ApprovalID string // empty when a rule allowed it
	ReceiptID  string // empty when it carried none
	At         time.Time
	// Recorded means its outcome was recorded, as unknown. Otherwise it
	// has no second entry: it is still running, or writing one failed, or
	// it was sent before outcomes were recorded.
	Recorded bool
	// SameSubject names the arguments that were the same, e.g. "order_id",
	// when others differed. Empty when every argument was the same.
	SameSubject string
	OtherAgent  string // who made it, when it wasn't the agent asking now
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

// Difference says how the attempt differs from the call being decided, e.g.
// "with the same order_id but different arguments". Empty when it doesn't.
func (a Attempt) Difference() string {
	out := ""
	switch {
	case a.SameSubject != "":
		out = "with the same " + a.SameSubject + " but different arguments"
	case a.OtherAgent != "":
		out = "with the same arguments"
	}
	if a.OtherAgent != "" {
		out += ", from the agent " + a.OtherAgent
	}
	return out
}

// Warning is what to tell an approver about the attempt, in one line.
func (a Attempt) Warning() string {
	which := ""
	if d := a.Difference(); d != "" {
		which = " " + d
	}
	return fmt.Sprintf("this may already have happened. The result of an earlier attempt%s isn't known (%s, %s). Check before you approve.",
		which, a.Name(), a.At.Local().Format("2006-01-02 15:04:05"))
}

// EarlierAttempts returns the attempts, other than through a itself, that
// may have happened, newest first: at a's exact call, and on a's subject. It
// reads the newest audit.MaxLimit entries about each.
func (s *Service) EarlierAttempts(ctx context.Context, a Approval) ([]Attempt, error) {
	history, ok := s.audit.(History)
	if !ok || policy.IsRead(a.Tool) { // outcomes are recorded for tool calls only
		return nil, nil
	}
	entries, err := history.ListAudit(ctx, audit.Filter{AgentID: a.AgentID, Tool: a.Tool, ParamsHash: a.ParamsHash, Limit: audit.MaxLimit})
	if err != nil {
		return nil, err
	}
	if a.SubjectHash != "" {
		// Any of the owner's agents: another one may have acted on the same
		// thing. Never another owner's, whose calls this approver can't see.
		onSubject, err := history.ListAudit(ctx, audit.Filter{OwnerID: a.OwnerID, Tool: a.Tool, SubjectHash: a.SubjectHash, Limit: audit.MaxLimit})
		if err != nil {
			return nil, err
		}
		entries = append(entries, onSubject...)
		slices.SortStableFunc(entries, func(x, y audit.Entry) int { return cmp.Compare(y.Seq, x.Seq) })
		entries = slices.CompactFunc(entries, func(x, y audit.Entry) bool { return x.ID == y.ID }) // one found both ways
	}
	// An attempt's entries share its receipt or, over stdio, its approval.
	// Those with neither can't be told apart, so those of the same agent
	// and arguments are counted: more sent than settled means at least one
	// isn't known.
	type key struct{ id, agent, params string }
	type tally struct {
		attempt Attempt // the newest one sent
		open    int     // sent, less those known to have succeeded or not been done
		sent    bool
	}
	tallies := map[key]*tally{}
	var order []key
	for _, e := range entries {
		if e.ApprovalID == a.ID {
			continue
		}
		k := key{id: e.ReceiptID}
		if k.id == "" {
			k.id = e.ApprovalID
		}
		if k.id == "" {
			k.agent, k.params = e.AgentID, e.ParamsHash
		}
		t := tallies[k]
		if t == nil {
			t = &tally{}
			tallies[k] = t
			order = append(order, k)
		}
		switch e.Outcome {
		case audit.OutcomeForwarded, audit.OutcomeObserved:
			t.open++
			if !t.sent {
				t.sent = true
				t.attempt.ApprovalID, t.attempt.ReceiptID, t.attempt.At = e.ApprovalID, e.ReceiptID, e.Time
				if e.ParamsHash != a.ParamsHash {
					t.attempt.SameSubject = a.SubjectArgs
				}
				if e.AgentID != a.AgentID {
					t.attempt.OtherAgent = e.AgentID
				}
			}
		case audit.OutcomeSucceeded, audit.OutcomeNotDone:
			t.open--
		case audit.OutcomeUnknown:
			t.attempt.Recorded = true
		}
	}
	var out []Attempt
	for _, k := range order {
		if t := tallies[k]; t.sent && t.open > 0 {
			out = append(out, t.attempt)
		}
	}
	return out, nil
}
