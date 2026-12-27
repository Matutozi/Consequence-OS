package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/matutozi/consequence-os/internal/audit"
	"github.com/matutozi/consequence-os/pkg/verify"
)

// Once a tool call is sent on, the log gets a second entry saying what
// came of it (gate.RecordOutcome):
//
//   - succeeded: the tool's own answer reports success;
//   - not_done: it certainly didn't happen, because nothing was sent, or
//     the receiver refused the receipt for a reason that would have been
//     the same however often the request arrived;
//   - unknown: anything else. A tool's error is unknown too: a tool that
//     timed out waiting for its own backend reports one, and the backend
//     may have acted.
//
// When in doubt it is unknown: a wrong not_done could lead someone to
// repeat an action that happened.

// attempt is one tool call on its way to the upstream. Only the first
// thing learned about it is recorded.
type attempt struct {
	id     json.RawMessage
	once   sync.Once
	record func(outcome audit.Outcome, why string)
}

// attemptKey is the context key for the attempt.
type attemptKey struct{}

func (a *attempt) settle(outcome audit.Outcome, why string) {
	if a != nil {
		a.once.Do(func() { a.record(outcome, why) })
	}
}

// answered settles the attempt if msg, one message from the upstream, is
// the answer to it.
func (a *attempt) answered(msg []byte) {
	if a == nil {
		return
	}
	if outcome, why, ok := outcomeOf(msg, a.id); ok {
		a.settle(outcome, why)
	}
}

// refused settles the attempt if resp is the receiver middleware refusing
// the receipt. It leaves resp's body as it was.
func (a *attempt) refused(resp *http.Response) {
	if a == nil || resp.StatusCode != http.StatusForbidden {
		return
	}
	const most = 64 << 10 // a refusal is a few hundred bytes
	body := resp.Body
	head, _ := io.ReadAll(io.LimitReader(body, most)) // an error comes up again when the rest is read
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), body), body}

	if _, err := verify.Canonicalize(head); err != nil {
		return
	}
	var m struct {
		Error struct {
			Code int `json:"code"`
			Data struct {
				Reason string `json:"reason"`
			} `json:"data"`
		} `json:"error"`
	}
	if json.Unmarshal(head, &m) != nil || m.Error.Code != verify.CodeReceiptRejected {
		return
	}
	if reason := m.Error.Data.Reason; neverRan[reason] {
		a.settle(audit.OutcomeNotDone, "the receiver refused the receipt: "+reason)
	} else {
		a.settle(audit.OutcomeUnknown, "the receiver refused the receipt, but an earlier delivery of the same request may have run")
	}
}

// neverRan are the refusals that hold for every delivery of a request.
// The others don't: if something between us and the receiver delivered the
// request twice, the first may have run and the second been refused as
// already_used, as expired, or because the receipt couldn't be checked.
var neverRan = map[string]bool{
	verify.Reason(verify.ErrMalformed):      true,
	verify.Reason(verify.ErrUnknownKey):     true,
	verify.Reason(verify.ErrBadSignature):   true,
	verify.Reason(verify.ErrNotCanonical):   true,
	verify.Reason(verify.ErrNotYetValid):    true,
	verify.Reason(verify.ErrToolMismatch):   true,
	verify.Reason(verify.ErrParamsMismatch): true,
	verify.Reason(verify.ErrMissing):        true,
	verify.Reason(verify.ErrWrongAudience):  true,
}

// neverSent reports whether err means no connection to the upstream was
// made, so nothing can have reached it.
func neverSent(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// outcomeOf reads what came of the tool call with this ID from one message.
// ok is false when the message isn't its answer, or can't be read the same
// way by everyone.
func outcomeOf(msg []byte, id json.RawMessage) (outcome audit.Outcome, why string, ok bool) {
	if _, err := verify.Canonicalize(msg); err != nil {
		return "", "", false
	}
	// Maps, not structs: Go matches struct fields whatever their case.
	var top map[string]json.RawMessage
	if json.Unmarshal(msg, &top) != nil {
		return "", "", false
	}
	want, haveID := listingID(id)
	got, _ := listingID(top["id"])
	if _, isRequest := top["method"]; isRequest || !haveID || got != want {
		return "", "", false
	}
	if _, isError := top["error"]; isError {
		return audit.OutcomeUnknown, "the tool server answered with an error", true
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(top["result"], &result) != nil || result == nil {
		return audit.OutcomeUnknown, "the tool server's answer has no result", true
	}
	if raw, has := result["resultType"]; has && string(bytes.TrimSpace(raw)) != `"complete"` {
		return audit.OutcomeUnknown, "the tool hasn't finished: it asked for something first", true
	}
	if raw, has := result["isError"]; has && string(bytes.TrimSpace(raw)) != "false" {
		return audit.OutcomeUnknown, "the tool reported an error, which doesn't say whether it acted", true
	}
	return audit.OutcomeSucceeded, "the tool reported success", true
}
