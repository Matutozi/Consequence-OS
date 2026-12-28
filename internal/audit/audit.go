// Package audit defines audit log entries, how to filter them, and the
// GET /v1/audit endpoint. Storage lives in internal/store.
package audit

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/matutozi/consequence-os/internal/policy"
)

// Outcome is what happened to a call after the policy decided.
type Outcome string

const (
	OutcomeForwarded Outcome = "forwarded" // sent on to the upstream tool server
	OutcomeBlocked   Outcome = "blocked"   // denied by policy
	OutcomeHeld      Outcome = "held"      // waiting for a human
	OutcomeRejected  Outcome = "rejected"  // malformed, never evaluated
	OutcomeApproved  Outcome = "approved"  // a human approved a held call
	OutcomeDeclined  Outcome = "declined"  // a human said no, or a retry of a declined call
	OutcomeExpired   Outcome = "expired"   // nobody decided on a held call in time
	// A decision that was recorded but didn't take effect, because another
	// approver decided first or saving it failed. It follows the entry it voids.
	OutcomeNotApplied Outcome = "not_applied"
	// OutcomeAskedUser: a local mode, such as the Claude Code hook, asked
	// the person at the keyboard. ConsequenceOS doesn't learn their answer.
	OutcomeAskedUser Outcome = "asked_user"

	// Tool definitions (see internal/toolpin). These entries are about a
	// tool, not a call: Tool names it, and Detail gives the hashes.
	OutcomeToolPinned   Outcome = "tool_pinned"   // listed for the first time, and pinned
	OutcomeToolChanged  Outcome = "tool_changed"  // listed with a definition other than its pin
	OutcomeToolAccepted Outcome = "tool_accepted" // a person accepted the change

	// OutcomeObserved: in observe mode, a call the policy would have
	// stopped went ahead. Decision and Rule say what the policy decided,
	// and Detail how the call would have been stopped.
	OutcomeObserved Outcome = "observed"

	// What came of a tool call that was sent on: a second entry, written
	// after the first (forwarded or observed) and naming the same receipt
	// and approval. The first is never edited. A call with no second entry
	// is one nobody knows the result of: treat it as OutcomeUnknown.
	OutcomeSucceeded Outcome = "succeeded" // the tool reported success
	OutcomeNotDone   Outcome = "not_done"  // it certainly didn't happen
	OutcomeUnknown   Outcome = "unknown"   // it may or may not have happened

	// OutcomeArchived: older entries were written to an archive file and
	// deleted from the log. Detail names the file and the entries.
	OutcomeArchived Outcome = "archived"
)

// Entry is one line in the audit log. It never holds raw arguments, only
// their hash and a short summary.
type Entry struct {
	ID         string       `json:"id"`
	Time       time.Time    `json:"time"`
	AgentID    string       `json:"agent_id"`
	OwnerID    string       `json:"owner_id"`
	Tool       string       `json:"tool"`
	ParamsHash string       `json:"params_hash,omitempty"`
	Summary    string       `json:"summary,omitempty"`
	Level      policy.Level `json:"level,omitempty"`
	// Score is the call's consequence score, 0 to 100. It's 0 for reads,
	// and for entries written before scores existed.
	Score      int           `json:"score,omitempty"`
	Decision   policy.Action `json:"decision,omitempty"`
	Rule       string        `json:"rule,omitempty"`
	Outcome    Outcome       `json:"outcome"`
	ApprovalID string        `json:"approval_id,omitempty"`
	ReceiptID  string        `json:"receipt_id,omitempty"`
	Detail     string        `json:"detail,omitempty"`
	// SubjectHash is a hash of what the call acts on, such as an order's ID,
	// when the config's subjects say which arguments name it. Calls with the
	// same one act on the same thing, whatever their other arguments.
	SubjectHash string `json:"subject_hash,omitempty"`

	// The hash chain (see chain.go). Seq is the entry's place in the log.
	Seq      int64  `json:"seq"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// Filter selects entries. Zero values mean "any".
type Filter struct {
	AgentID string
	OwnerID string
	Tool    string
	// ParamsHash finds calls with exactly these arguments.
	ParamsHash string
	// SubjectHash finds calls that act on the same thing.
	SubjectHash string
	Decision    policy.Action
	Since       time.Time // inclusive
	Until       time.Time // exclusive
	Limit       int
}

const (
	DefaultLimit = 100
	MaxLimit     = 1000
)

// Matches reports whether e passes every set field of the filter.
func (f Filter) Matches(e Entry) bool {
	switch {
	case f.AgentID != "" && e.AgentID != f.AgentID:
		return false
	case f.OwnerID != "" && e.OwnerID != f.OwnerID:
		return false
	case f.Tool != "" && e.Tool != f.Tool:
		return false
	case f.ParamsHash != "" && e.ParamsHash != f.ParamsHash:
		return false
	case f.SubjectHash != "" && e.SubjectHash != f.SubjectHash:
		return false
	case f.Decision != "" && e.Decision != f.Decision:
		return false
	case !f.Since.IsZero() && e.Time.Before(f.Since):
		return false
	case !f.Until.IsZero() && !e.Time.Before(f.Until):
		return false
	}
	return true
}

// EffectiveLimit returns the limit to apply, after defaults and the cap.
func (f Filter) EffectiveLimit() int {
	switch {
	case f.Limit <= 0:
		return DefaultLimit
	case f.Limit > MaxLimit:
		return MaxLimit
	}
	return f.Limit
}

// ParseFilter reads ?agent=&tool=&decision=&since=&until=&limit= from a URL.
// Times are RFC 3339, e.g. 2026-11-02T10:00:00Z.
func ParseFilter(q url.Values) (Filter, error) {
	f := Filter{
		AgentID:  q.Get("agent"),
		Tool:     q.Get("tool"),
		Decision: policy.Action(q.Get("decision")),
	}
	switch f.Decision {
	case "", policy.ActionAllow, policy.ActionAsk, policy.ActionDeny:
	default:
		return Filter{}, fmt.Errorf("decision must be allow, ask or deny")
	}

	var err error
	if f.Since, err = parseTime(q.Get("since")); err != nil {
		return Filter{}, fmt.Errorf("since: %w", err)
	}
	if f.Until, err = parseTime(q.Get("until")); err != nil {
		return Filter{}, fmt.Errorf("until: %w", err)
	}
	if s := q.Get("limit"); s != "" {
		if f.Limit, err = strconv.Atoi(s); err != nil || f.Limit < 1 {
			return Filter{}, fmt.Errorf("limit must be a positive number")
		}
	}
	return f, nil
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("want an RFC 3339 time like 2026-11-02T10:00:00Z")
	}
	return t, nil
}

// Lister is the part of the store the audit endpoint needs. Go interfaces
// are usually declared by the code that uses them, like this one.
type Lister interface {
	ListAudit(ctx context.Context, f Filter) ([]Entry, error)
}
