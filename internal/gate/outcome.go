package gate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/matutozi/consequence-os/internal/approval"
	"github.com/matutozi/consequence-os/internal/audit"
)

// outcomeTimeout bounds how long recording an outcome may hold up the
// tool's answer.
const outcomeTimeout = 5 * time.Second

// RecordOutcome writes what came of a call that was sent on, as a second
// entry after sent, the one Admit wrote. sent itself is never edited.
//
// It returns nothing, on purpose. The action may already have happened, so
// failing to record it must not turn the answer into an error: an agent
// told the call failed would try it again. A failure is logged, and a call
// with no second entry counts as unknown. It writes even when ctx is
// cancelled, since the agent hanging up is one of the outcomes to record.
func (g *Gate) RecordOutcome(ctx context.Context, sent audit.Entry, outcome audit.Outcome, why string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), outcomeTimeout)
	defer cancel()
	e := sent
	e.ID, e.Time = "", time.Time{} // its own
	e.Outcome, e.Detail = outcome, why
	if err := g.Record(ctx, e); err != nil {
		g.log.Error("outcome not recorded; the call counts as unknown", "tool", e.Tool, "outcome", outcome,
			"approval_id", e.ApprovalID, "receipt_id", e.ReceiptID, "err", err)
	}
}

// lookEarlier finds the earlier attempts whose result isn't known. It only
// informs: a failed lookup doesn't stop the call.
func (g *Gate) lookEarlier(ctx context.Context, res *Result) {
	var err error
	if res.Earlier, err = g.approvals.EarlierAttempts(ctx, res.Approval); err != nil {
		g.log.Error("earlier attempts not looked up", "approval_id", res.Approval.ID, "err", err)
		res.EarlierUnchecked = true
	}
}

// follows names the earlier attempts, for the Detail of this attempt's
// entries, or is empty when there are none.
func follows(earlier []approval.Attempt) string {
	if len(earlier) == 0 {
		return ""
	}
	const most = 3
	var names []string
	for i, at := range earlier {
		if i == most {
			names = append(names, fmt.Sprintf("and %d more", len(earlier)-most))
			break
		}
		names = append(names, at.Name())
	}
	return "follows an earlier attempt whose result isn't known: " + strings.Join(names, ", ")
}
