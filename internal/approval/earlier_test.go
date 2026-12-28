package approval_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/matutozi/consequence-os/internal/approval"
	"github.com/matutozi/consequence-os/internal/audit"
	"github.com/matutozi/consequence-os/internal/policy"
	"github.com/matutozi/consequence-os/internal/store"
)

func TestEarlierAttempts(t *testing.T) {
	sent := func(o audit.Outcome, apr, rcpt string) audit.Entry {
		return audit.Entry{AgentID: "support-bot", Tool: "records.delete", ParamsHash: "sha256:5000", Outcome: o, ApprovalID: apr, ReceiptID: rcpt}
	}
	other := func(change func(*audit.Entry)) audit.Entry {
		e := sent(audit.OutcomeForwarded, "apr_x", "rcpt_x")
		change(&e)
		return e
	}
	const fwd, obs, ok, not, unk = audit.OutcomeForwarded, audit.OutcomeObserved, audit.OutcomeSucceeded, audit.OutcomeNotDone, audit.OutcomeUnknown
	tests := []struct {
		name string
		log  []audit.Entry // oldest first
		want string        // the attempts' names, newest first
	}{
		{"none", nil, ""},
		{"succeeded", []audit.Entry{sent(fwd, "apr_1", "rcpt_1"), sent(ok, "apr_1", "rcpt_1")}, ""},
		{"not done", []audit.Entry{sent(fwd, "apr_1", "rcpt_1"), sent(not, "apr_1", "rcpt_1")}, ""},
		{"unknown", []audit.Entry{sent(fwd, "apr_1", "rcpt_1"), sent(unk, "apr_1", "rcpt_1")}, "approval apr_1"},
		{"no second entry", []audit.Entry{sent(fwd, "apr_1", "rcpt_1")}, "approval apr_1"},
		{"allowed by a rule", []audit.Entry{sent(fwd, "", "rcpt_1")}, "receipt rcpt_1"},
		{"observed", []audit.Entry{sent(obs, "", "")}, "sent 2026-11-02T10:00:00Z"},
		{"held or declined, never sent", []audit.Entry{sent(audit.OutcomeHeld, "apr_1", ""), sent(audit.OutcomeDeclined, "apr_1", "")}, ""},
		// A later success doesn't say what became of the first one.
		{"unknown, then succeeded", []audit.Entry{sent(fwd, "apr_1", "rcpt_1"), sent(unk, "apr_1", "rcpt_1"), sent(fwd, "apr_2", "rcpt_2"), sent(ok, "apr_2", "rcpt_2")}, "approval apr_1"},
		{"two unknown", []audit.Entry{sent(fwd, "apr_1", "rcpt_1"), sent(unk, "apr_1", "rcpt_1"), sent(fwd, "apr_2", "rcpt_2")}, "approval apr_2, approval apr_1"},
		{"over stdio, no receipts", []audit.Entry{sent(fwd, "apr_1", ""), sent(ok, "apr_1", ""), sent(fwd, "apr_2", ""), sent(unk, "apr_2", "")}, "approval apr_2"},
		{"neither receipt nor approval: one of two settled", []audit.Entry{sent(fwd, "", ""), sent(ok, "", ""), sent(fwd, "", "")}, "sent 2026-11-02T10:00:00Z"},
		{"neither receipt nor approval: both settled", []audit.Entry{sent(fwd, "", ""), sent(ok, "", ""), sent(fwd, "", ""), sent(not, "", "")}, ""},
		{"another agent, tool or arguments", []audit.Entry{
			other(func(e *audit.Entry) { e.AgentID = "other-bot" }), other(func(e *audit.Entry) { e.Tool = "records.move" }),
			other(func(e *audit.Entry) { e.ParamsHash = "sha256:1" }),
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			for _, entry := range tt.log {
				entry.Time = *e.clock
				if _, err := e.store.AppendAudit(context.Background(), entry); err != nil {
					t.Fatal(err)
				}
			}
			a := e.check(t, request("5000")).Approval
			got, err := e.svc.EarlierAttempts(context.Background(), a)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, at := range got {
				names = append(names, at.Name())
			}
			if strings.Join(names, ", ") != tt.want {
				t.Errorf("earlier attempts = %v, want %q", names, tt.want)
			}
		})
	}
}

// An attempt on the same thing counts, even with other arguments or from
// another of the owner's agents.
func TestEarlierAttemptsOnTheSameSubject(t *testing.T) {
	base := audit.Entry{AgentID: "support-bot", OwnerID: "acme", Tool: "records.delete", ParamsHash: "sha256:other",
		SubjectHash: "sha256:order-1042", ApprovalID: "apr_1", ReceiptID: "rcpt_1"}
	with := func(changes ...func(*audit.Entry)) (out []audit.Entry) {
		for _, change := range changes {
			e := base
			change(&e)
			out = append(out, e)
		}
		return out
	}
	outcome := func(o audit.Outcome) func(*audit.Entry) { return func(e *audit.Entry) { e.Outcome = o } }
	but := func(o audit.Outcome, change func(*audit.Entry)) func(*audit.Entry) {
		return func(e *audit.Entry) { e.Outcome = o; change(e) }
	}
	const fwd, ok, not, unk = audit.OutcomeForwarded, audit.OutcomeSucceeded, audit.OutcomeNotDone, audit.OutcomeUnknown
	const differ = "the same order_id but different arguments"
	tests := []struct {
		name string
		log  []audit.Entry
		want string // names, newest first
		page string // on the page
	}{
		{"unknown", with(outcome(fwd), outcome(unk)), "approval apr_1", differ},
		{"no second entry", with(outcome(fwd)), "approval apr_1", differ},
		{"succeeded: a second one is meant", with(outcome(fwd), outcome(ok)), "", ""},
		{"not done", with(outcome(fwd), outcome(not)), "", ""},
		{"held or declined, never sent", with(outcome(audit.OutcomeHeld), outcome(audit.OutcomeDeclined)), "", ""},
		{"another agent of this owner", with(but(fwd, func(e *audit.Entry) { e.AgentID = "billing-bot" })), "approval apr_1", "from the agent billing-bot"},
		{"another owner's agent", with(but(fwd, func(e *audit.Entry) { e.OwnerID, e.AgentID = "globex", "globex-bot" })), "", ""},
		{"another tool", with(but(fwd, func(e *audit.Entry) { e.Tool = "records.move" })), "", ""},
		{"another subject", with(but(fwd, func(e *audit.Entry) { e.SubjectHash = "sha256:order-1043" })), "", ""},
		{"no subject", with(but(fwd, func(e *audit.Entry) { e.SubjectHash = "" })), "", ""},
		{"these arguments too: named once", with(but(fwd, func(e *audit.Entry) { e.ParamsHash = "sha256:5000" })), "approval apr_1", "result was recorded"},
		// With no receipt or approval to go by, one call's success must not
		// settle another call's attempt.
		{"no receipts: another call's success settles nothing", with(
			but(fwd, func(e *audit.Entry) { e.ApprovalID, e.ReceiptID, e.ParamsHash = "", "", "sha256:a" }),
			but(fwd, func(e *audit.Entry) { e.ApprovalID, e.ReceiptID, e.ParamsHash = "", "", "sha256:b" }),
			but(ok, func(e *audit.Entry) { e.ApprovalID, e.ReceiptID, e.ParamsHash = "", "", "sha256:b" }),
		), "sent 2026-11-02T10:00:00Z", differ},
		{"no receipts: two different calls are two attempts", with(
			but(fwd, func(e *audit.Entry) { e.ApprovalID, e.ReceiptID, e.ParamsHash = "", "", "sha256:a" }),
			but(fwd, func(e *audit.Entry) { e.ApprovalID, e.ReceiptID, e.ParamsHash = "", "", "sha256:b" }),
		), "sent 2026-11-02T10:00:00Z, sent 2026-11-02T10:00:00Z", differ},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			for _, entry := range tt.log {
				entry.Time = *e.clock
				if _, err := e.store.AppendAudit(context.Background(), entry); err != nil {
					t.Fatal(err)
				}
			}
			req := request("5000")
			req.Subject = policy.Subject{Args: "order_id", Hash: "sha256:order-1042"}
			a := e.check(t, req).Approval
			got, err := e.svc.EarlierAttempts(context.Background(), a)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, at := range got {
				names = append(names, at.Name())
			}
			if strings.Join(names, ", ") != tt.want {
				t.Errorf("earlier attempts = %v, want %q", names, tt.want)
			}
			mux := http.NewServeMux()
			mux.HandleFunc("GET /approvals/{id}", approval.NewHandlers(e.svc, slog.New(slog.DiscardHandler)).Page)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/approvals/"+a.ID+"?token="+e.token(t, a.ID), nil))
			body := rec.Body.String()
			if warned := strings.Contains(body, "This may already have happened"); warned != (tt.want != "") || !strings.Contains(body, tt.page) {
				t.Errorf("warned = %v, want %q on the page:\n%s", warned, tt.page, body)
			}
			if !strings.Contains(body, `value="approve"`) {
				t.Error("the approver can't decide")
			}
		})
	}
}

// unlistable records entries but can't list them.
type unlistable struct{ *store.Memory }

func (unlistable) ListAudit(context.Context, audit.Filter) ([]audit.Entry, error) {
	return nil, errors.New("timeout")
}

// Not being able to look must not stop the approver, only warn them.
func TestPageWorksWhenEarlierAttemptsCannotBeRead(t *testing.T) {
	st := store.NewMemory()
	e := envWith(t, st, unlistable{st}, st)
	id := e.check(t, request("5000")).Approval.ID
	mux := http.NewServeMux()
	mux.HandleFunc("GET /approvals/{id}", approval.NewHandlers(e.svc, slog.New(slog.DiscardHandler)).Page)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/approvals/"+id+"?token="+e.token(t, id), nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, `value="approve"`) || !strings.Contains(body, "check for an earlier attempt") {
		t.Errorf("page = %d %s", rec.Code, body)
	}
}
