package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/matutozi/consequence-os/internal/approval"
	"github.com/matutozi/consequence-os/internal/audit"
	"github.com/matutozi/consequence-os/internal/gate"
	"github.com/matutozi/consequence-os/internal/policy"
	"github.com/matutozi/consequence-os/internal/store"
)

// After each tool call, a second audit entry says what came of it:
// succeeded, not_done, or unknown when we can't be sure.

// withUpstream points a fixture's proxy at another tool server.
func withUpstream(t *testing.T, f fixture, h http.Handler) fixture {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return withUpstreamURL(t, f, srv.URL+"/mcp")
}

func withUpstreamURL(t *testing.T, f fixture, url string) fixture {
	t.Helper()
	f.opts.Upstream = url
	p, err := New(f.opts)
	if err != nil {
		t.Fatal(err)
	}
	f.proxy = p
	return f
}

// auditTrail returns the log, oldest first.
func auditTrail(t *testing.T, st store.Store) []audit.Entry {
	t.Helper()
	var out []audit.Entry
	if err := st.ForEachAudit(context.Background(), func(e audit.Entry) error { out = append(out, e); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func answerJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

const (
	toolOK      = `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"done"}],"isError":false}}`
	toolRefused = `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"refused"}],"isError":true}}`
	toolTimeout = `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"call failed: timeout"}],"isError":true}}`
)

func refusedReceipt(reason string) string {
	return `{"jsonrpc":"2.0","id":7,"error":{"code":-31001,"message":"ConsequenceOS receipt rejected","data":{"reason":"` + reason + `"}}}`
}

func sse(w http.ResponseWriter, events ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, e := range events {
		_, _ = io.WriteString(w, "data: "+e+"\n\n")
	}
}

func TestOutcomeOfACall(t *testing.T) {
	var acted atomic.Bool
	tests := []struct {
		name      string
		upstream  http.HandlerFunc
		hangUp    bool // the agent gives up waiting
		wantActed bool // whether the action really happened, which the gate can't see
		want      string
	}{
		// The six rows of docs/experiments/refund-outcomes.
		{name: "row 1: success", wantActed: true, want: "succeeded",
			upstream: func(w http.ResponseWriter, _ *http.Request) { acted.Store(true); answerJSON(w, 200, toolOK) }},
		{name: "row 2: the tool says it was refused", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 200, toolRefused) }},
		{name: "row 3: the tool timed out before acting", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 200, toolTimeout) }},
		{name: "row 4: the tool timed out after acting", wantActed: true, want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) { acted.Store(true); answerJSON(w, 200, toolTimeout) }},
		{name: "row 5: the connection dropped", wantActed: true, want: "unknown",
			upstream: func(http.ResponseWriter, *http.Request) { acted.Store(true); panic(http.ErrAbortHandler) }},
		{name: "row 6: the agent hung up", hangUp: true, wantActed: true, want: "unknown",
			upstream: func(_ http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body) // only then does the server notice a hang-up
				acted.Store(true)
				<-r.Context().Done()
			}},

		// Refusals that would be the same however often the call arrived.
		{name: "receipt refused: other arguments", want: "not_done",
			upstream: func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 403, refusedReceipt("params_mismatch")) }},
		{name: "receipt refused: missing", want: "not_done",
			upstream: func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 403, refusedReceipt("missing")) }},
		// If the request was delivered twice, the first may have acted.
		{name: "receipt refused: already used", wantActed: true, want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) {
				acted.Store(true)
				answerJSON(w, 403, refusedReceipt("already_used"))
			}},
		{name: "receipt refused: expired", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 403, refusedReceipt("expired")) }},
		{name: "receipt could not be checked", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 403, refusedReceipt("invalid")) }},
		{name: "a 403 that isn't about the receipt", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 403, `{"error":"forbidden"}`) }},

		{name: "HTTP 500", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 500, toolOK) }},
		{name: "a JSON-RPC error", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) {
				answerJSON(w, 200, `{"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":"internal"}}`)
			}},
		{name: "an answer to another request", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) {
				answerJSON(w, 200, strings.Replace(toolOK, `"id":7`, `"id":8`, 1))
			}},
		{name: "an answer that reads two ways", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) {
				answerJSON(w, 200, `{"jsonrpc":"2.0","id":7,"result":{"isError":true,"isError":false}}`)
			}},
		{name: "a result cut short", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "5000")
				answerJSON(w, 200, toolOK)
			}},
		{name: "the tool asks for input first", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) {
				answerJSON(w, 200, `{"jsonrpc":"2.0","id":7,"result":{"resultType":"input_required","inputRequests":{"q":{"method":"elicitation/create","params":{"message":"Which?"}}}}}`)
			}},

		{name: "event stream: success after progress", wantActed: true, want: "succeeded",
			upstream: func(w http.ResponseWriter, _ *http.Request) {
				acted.Store(true)
				sse(w, `{"jsonrpc":"2.0","method":"notifications/progress","params":{}}`, toolOK)
			}},
		{name: "event stream: tool error", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) { sse(w, toolTimeout) }},
		{name: "event stream: ends without an answer", want: "unknown",
			upstream: func(w http.ResponseWriter, _ *http.Request) {
				sse(w, `{"jsonrpc":"2.0","method":"notifications/progress","params":{}}`)
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			acted.Store(false)
			f := withUpstream(t, newFixture(t, nil), tt.upstream)
			gate := httptest.NewServer(f.proxy)
			defer gate.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if tt.hangUp {
				ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
			}
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, gate.URL+"/mcp", strings.NewReader(call("records.delete", `{"amount":20}`)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+agentKey)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			gate.Close() // waits for the handler, so the entries are written

			if acted.Load() != tt.wantActed {
				t.Fatalf("acted = %v, want %v: the test's tool server is wrong", acted.Load(), tt.wantActed)
			}
			wantOutcome(t, f.store, tt.want)
		})
	}

	t.Run("nothing listens at the tool server's address", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL + "/mcp"
		srv.Close()
		f := withUpstreamURL(t, newFixture(t, nil), url)
		f.do(http.MethodPost, call("records.delete", `{"amount":20}`), nil)
		wantOutcome(t, f.store, "not_done")
	})
}

// wantOutcome checks the log holds one call: its forwarded entry, then one
// entry with the outcome, naming the same receipt, in an intact chain.
func wantOutcome(t *testing.T, st store.Store, want string) {
	t.Helper()
	var log []audit.Entry
	for _, e := range auditTrail(t, st) {
		if e.Tool == "records.delete" { // not what the server asked of the client during it
			log = append(log, e)
		}
	}
	if len(log) != 2 {
		t.Fatalf("the log has %d entries, want the forwarded one and its outcome (%s): %+v", len(log), want, log)
	}
	first, second := log[0], log[1]
	if first.Outcome != audit.OutcomeForwarded {
		t.Errorf("first entry = %s, want forwarded", first.Outcome)
	}
	if string(second.Outcome) != want {
		t.Errorf("second entry = %s (%s), want %s", second.Outcome, second.Detail, want)
	}
	if second.ReceiptID == "" || second.ReceiptID != first.ReceiptID || second.ParamsHash != first.ParamsHash || second.ID == first.ID {
		t.Errorf("the entries don't belong together:\n%+v\n%+v", first, second)
	}
	if second.Detail == "" {
		t.Error("the second entry doesn't say why")
	}
	if r, err := audit.VerifyChain(context.Background(), st); err != nil || !r.Intact {
		t.Errorf("chain = %+v, %v", r, err)
	}
}

// noOutcomeStore can't write what came of a call; everything else works.
type noOutcomeStore struct {
	*store.Memory
	fail atomic.Bool
}

func (s *noOutcomeStore) AppendAudit(ctx context.Context, e audit.Entry) (audit.Entry, error) {
	switch string(e.Outcome) {
	case "succeeded", "not_done", "unknown":
		if s.fail.Load() {
			return audit.Entry{}, errors.New("disk full")
		}
	}
	return s.Memory.AppendAudit(ctx, e)
}

// The action may have happened, so failing to record its outcome must not
// turn the tool's answer into an error.
func TestAnswerSurvivesAFailedOutcomeWrite(t *testing.T) {
	st := &noOutcomeStore{Memory: store.NewMemory()}
	st.fail.Store(true)
	f := newFixture(t, st)
	var log syncBuffer
	f.opts.Log = slog.New(slog.NewTextHandler(&log, nil))
	f = withUpstream(t, f, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 200, toolOK) }))

	rec := f.do(http.MethodPost, call("records.delete", `{"amount":20}`), nil)
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != toolOK {
		t.Errorf("answer = %d %s, want the tool's own", rec.Code, rec.Body)
	}
	if n := len(auditTrail(t, st)); n != 1 {
		t.Errorf("%d entries, want only the forwarded one", n)
	}
	if !strings.Contains(log.String(), "outcome not recorded") {
		t.Errorf("the server log doesn't mention it: %s", log.String())
	}
}

// A second approval for a call that may already have happened: the page
// warns, and still lets the approver decide; the log links the two.
func TestApprovalWarnsAboutAnEarlierAttempt(t *testing.T) {
	del := call("records.delete", `{"collection":"logs_1","amount":5000}`)
	tests := []struct {
		name      string
		first     http.HandlerFunc // how the tool server answers the first attempt
		noOutcome bool             // the first attempt's outcome can't be written
		want      string           // what the page says of it; empty for no warning
	}{
		{"unknown", func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 200, toolTimeout) }, false, "its result is unknown"},
		{"no second entry", func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 200, toolOK) }, true, "no result was recorded"},
		{"succeeded", func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 200, toolOK) }, false, ""},
		{"not done", func(w http.ResponseWriter, _ *http.Request) { answerJSON(w, 403, refusedReceipt("params_mismatch")) }, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := &noOutcomeStore{Memory: store.NewMemory()}
			st.fail.Store(tt.noOutcome)
			var calls atomic.Int32
			f := withUpstream(t, newFixture(t, st), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					tt.first(w, r)
					return
				}
				answerJSON(w, 200, toolOK)
			}))
			firstID := approvalID(t, f.do(http.MethodPost, del, nil).Body.String())
			if page := approvalPage(t, f, firstID); strings.Contains(page, "earlier attempt") {
				t.Error("the first request warns about an earlier attempt")
			}
			approveDirectly(t, f, firstID, true)
			f.do(http.MethodPost, del, nil)

			secondID := approvalID(t, f.do(http.MethodPost, del, nil).Body.String())
			if secondID == firstID {
				t.Fatal("the retry reused a spent approval")
			}
			page := approvalPage(t, f, secondID)
			if tt.want == "" {
				if strings.Contains(page, "earlier attempt") {
					t.Errorf("the page warns, though the first attempt %s", tt.name)
				}
			} else if !strings.Contains(page, tt.want) || !strings.Contains(page, firstID) || !strings.Contains(page, "This may already have happened") {
				t.Errorf("the page doesn't warn (%q, naming %s):\n%s", tt.want, firstID, page)
			}

			// Warn only: the second approval still works.
			approveDirectly(t, f, secondID, true)
			f.do(http.MethodPost, del, nil)
			if calls.Load() != 2 {
				t.Errorf("the tool server got %d calls, want 2", calls.Load())
			}
			linked := map[audit.Outcome]bool{}
			for _, e := range auditTrail(t, st) {
				if e.ApprovalID == secondID && strings.Contains(e.Detail, firstID) {
					linked[e.Outcome] = true
				}
			}
			if want := tt.want != ""; linked[audit.OutcomeHeld] != want || linked[audit.OutcomeForwarded] != want {
				t.Errorf("entries of the second attempt naming the first: %v, want held and forwarded = %v", linked, want)
			}
		})
	}
}

// An agent that starts over sends the same order with another ID. That is
// a different call, but the approver is still warned about the first one,
// and the log links the two.
func TestApprovalWarnsAboutAnotherIDForTheSameOrder(t *testing.T) {
	st := store.NewMemory()
	var calls atomic.Int32
	f := newFixture(t, st)
	engine, err := policy.NewEngine(defaultRules(), policy.Levels{"records.delete": policy.LevelIrreversible},
		policy.WithSubjects(policy.Subjects{"records.delete": {"order_id"}}))
	if err != nil {
		t.Fatal(err)
	}
	f.opts.Engine = engine
	f = withUpstream(t, f, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			answerJSON(w, 200, toolTimeout)
			return
		}
		answerJSON(w, 200, toolOK)
	}))
	del := func(order, id string) string {
		return call("records.delete", `{"order_id":"`+order+`","amount":8400,"refund_id":"`+id+`"}`)
	}
	attempt := func(order, id string) (apr, page string) {
		t.Helper()
		apr = approvalID(t, f.do(http.MethodPost, del(order, id), nil).Body.String())
		page = approvalPage(t, f, apr)
		approveDirectly(t, f, apr, true)
		f.do(http.MethodPost, del(order, id), nil)
		return apr, page
	}
	first, page := attempt("1042", "rf-1")
	if strings.Contains(page, "may already have happened") {
		t.Error("the first request warns")
	}
	second, page := attempt("1042", "made-up")
	if !strings.Contains(page, "This may already have happened") || !strings.Contains(page, first) || !strings.Contains(page, "the same order_id but different arguments") {
		t.Errorf("the page doesn't warn about %s:\n%s", first, page)
	}
	if _, page := attempt("1043", "rf-2"); strings.Contains(page, "may already have happened") {
		t.Error("another order warns")
	}
	subject := ""
	linked := map[audit.Outcome]bool{}
	for _, e := range auditTrail(t, st) {
		if strings.Contains(e.SubjectHash+e.Summary+e.Detail, "1042") {
			t.Errorf("the log holds the order's ID: %+v", e)
		}
		switch e.ApprovalID {
		case first:
			if subject = e.SubjectHash; subject == "" {
				t.Errorf("%s entry has no subject", e.Outcome)
			}
		case second:
			if e.SubjectHash == "" || e.SubjectHash != subject {
				t.Errorf("%s entry's subject is %q, want the first's %q", e.Outcome, e.SubjectHash, subject)
			}
			linked[e.Outcome] = linked[e.Outcome] || strings.Contains(e.Detail, first)
		}
	}
	if !linked[audit.OutcomeHeld] || !linked[audit.OutcomeForwarded] {
		t.Errorf("entries of the second attempt naming the first: %v, want held and forwarded", linked)
	}
}

// approvalPage is what the approver sees at the link they were sent.
func approvalPage(t *testing.T, f fixture, id string) string {
	t.Helper()
	token := ""
	sc := bufio.NewScanner(strings.NewReader(f.approvalLog.String()))
	for sc.Scan() {
		if _, after, ok := strings.Cut(sc.Text(), id+"?token="); ok {
			token = strings.TrimRight(strings.Fields(after)[0], `"`)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /approvals/{id}", approval.NewHandlers(f.approvals, slog.New(slog.DiscardHandler)).Page)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/approvals/"+id+"?token="+token, nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `value="approve"`) {
		t.Fatalf("the approver can't decide: %d %s", rec.Code, rec.Body)
	}
	return rec.Body.String()
}

// The stdio wrapper records outcomes too.
func TestStdioOutcomes(t *testing.T) {
	f := newStdioFixture(t)
	f.send(stdioCall(1, "records.delete", `{"amount":20}`))
	f.recv()
	f.send(stdioCall(2, "die", `{}`)) // the server exits without answering
	f.recv()
	<-f.finished

	st, err := store.OpenFile(f.stateDir, store.FileOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var got []string
	for _, e := range auditTrail(t, st) {
		got = append(got, e.Tool+" "+string(e.Outcome))
	}
	want := "records.delete forwarded, records.delete succeeded, die forwarded, die unknown"
	if strings.Join(got, ", ") != want {
		b, _ := json.Marshal(got)
		t.Errorf("log = %s, want %s", b, want)
	}
}

// Two calls in flight under one ID: an answer can't be matched to either.
func TestStdioReusedRequestID(t *testing.T) {
	st := store.NewMemory()
	f := newFixture(t, st)
	s := &stdio{opts: StdioOptions{Log: slog.New(slog.DiscardHandler)}}
	s.opts.Open = func(context.Context) (*gate.Gate, *approval.Service, func(), error) {
		return f.proxy.gate, f.approvals, func() {}, nil
	}
	calls := []audit.Entry{{Tool: "a"}, {Tool: "b"}}
	s.settle(calls, func() (audit.Outcome, string, bool) { return audit.OutcomeSucceeded, "the tool reported success", true })
	log := auditTrail(t, st)
	if len(log) != 2 || log[0].Outcome != audit.OutcomeUnknown || log[1].Outcome != audit.OutcomeUnknown {
		t.Errorf("log = %+v, want two unknown", log)
	}
}
