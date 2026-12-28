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
