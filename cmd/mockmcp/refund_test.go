package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The mock shop refunds each refund_id once, so a retry after a lost reply
// can't pay twice. The three rows of docs/experiments/refund-outcomes.
func TestRefundIDs(t *testing.T) {
	const noID = `{"order_id":"1042","amount":8400,"currency":"USD"}`
	withID := func(order, id string) string {
		return `{"order_id":"` + order + `","amount":8400,"currency":"USD","refund_id":"` + id + `"}`
	}
	tests := []struct {
		name          string
		first, second string
		wantErr       bool // the second call is refused
		wantRefunds   string
	}{
		{"no refund_id: refused", noID, noID, true, "Refunds made so far: 0."},
		{"an empty refund_id: refused", withID("1042", " "), withID("1042", ""), true, "Refunds made so far: 0."},
		{"the same refund_id on the retry", withID("1043", "rf-1"), withID("1043", "rf-1"), false, "Refunds made so far: 1."},
		{"a genuine second refund, new refund_id", withID("1044", "rf-2"), withID("1044", "rf-3"), false, "Refunds made so far: 2."},
		{"a refund_id reused for another order: refused", withID("1045", "rf-4"), withID("1046", "rf-4"), true, "Refunds made so far: 1."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := NewServer(defaultTools(), slog.New(slog.DiscardHandler))
			callRefund(t, srv, tt.first)
			text, isError := callRefund(t, srv, tt.second)
			if isError != tt.wantErr || !strings.Contains(text, tt.wantRefunds) {
				t.Errorf("second call: %q (error %v), want error %v and %q", text, isError, tt.wantErr, tt.wantRefunds)
			}
		})
	}
}

func callRefund(t *testing.T, srv http.Handler, args string) (text string, isError bool) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund_order","arguments":`+args+`}}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	raw, _ := io.ReadAll(rec.Body)
	var out struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Result.Content) != 1 {
		t.Fatalf("refund_order answered %s", raw)
	}
	return out.Result.Content[0].Text, out.Result.IsError
}

// A shop whose reply is lost: the tool can't say whether it refunded, and
// a retry with the same refund_id finds that it did.
func TestLostReply(t *testing.T) {
	srv := NewServer([]tool{refundTool(&mockShop{loseFirstReply: true})}, slog.New(slog.DiscardHandler))
	const args = `{"order_id":"1042","amount":8400,"currency":"USD","refund_id":"rf-1"}`
	if text, isError := callRefund(t, srv, args); !isError || !strings.Contains(text, "may or may not") {
		t.Errorf("first call: %q (error %v)", text, isError)
	}
	if text, isError := callRefund(t, srv, args); isError || !strings.Contains(text, "already made") || !strings.Contains(text, "so far: 1.") {
		t.Errorf("retry: %q (error %v)", text, isError)
	}
}
