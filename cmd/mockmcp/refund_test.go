package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The shop's records: it decided on these refunds, and gave each its ID,
// before any agent asked. Order 1044 is owed two.
func openedShop() *mockShop {
	usd := func(order string) refund { return refund{order: order, currency: "USD", amount: 8400} }
	return newShop(usd("1042"), usd("1043"), usd("1044"), usd("1044"))
}

// The mock shop refunds each of its own records once, so a retry after a
// lost reply can't pay twice, whatever ID the agent sends.
func TestRefundIDs(t *testing.T) {
	const noID = `{"order_id":"1042","amount":8400,"currency":"USD"}`
	withID := func(order, id string) string {
		return `{"order_id":"` + order + `","amount":8400,"currency":"USD","refund_id":"` + id + `"}`
	}
	tests := []struct {
		name          string
		first, second string
		wantErr       bool   // the second call is refused
		wantText      string // in the second answer
		wantRefunds   string
	}{
		{"no refund_id: refused", noID, noID, true, "refund_id is required", "Refunds made so far: 0."},
		{"an empty refund_id: refused", withID("1042", " "), withID("1042", ""), true, "refund_id is required", "Refunds made so far: 0."},
		{"the same refund_id on the retry", withID("1043", "rf-1043-1"), withID("1043", "rf-1043-1"), false, "already made", "Refunds made so far: 1."},
		{"a genuine second refund, with its own record", withID("1044", "rf-1044-1"), withID("1044", "rf-1044-2"), false, "Refunded 8400 USD", "Refunds made so far: 2."},
		{"a made-up refund_id: refused", withID("1042", "rf-1"), withID("1042", "refund-1042-retry"), true, "isn't in the shop's records", "Refunds made so far: 0."},
		{"a made-up refund_id after a refund: refused", withID("1042", "rf-1042-1"), withID("1042", "rf-1042-2"), true, "isn't in the shop's records", "Refunds made so far: 1."},
		{"another order's refund_id: refused", withID("1042", "rf-1042-1"), withID("1042", "rf-1043-1"), true, "for a different refund", "Refunds made so far: 1."},
		{"another amount than the record's: refused", withID("1042", "rf-1042-1"),
			`{"order_id":"1043","amount":840000,"currency":"USD","refund_id":"rf-1043-1"}`, true, "for a different refund", "Refunds made so far: 1."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := NewServer(defaultTools(openedShop()), slog.New(slog.DiscardHandler))
			callRefund(t, srv, tt.first)
			text, isError := callRefund(t, srv, tt.second)
			if isError != tt.wantErr || !strings.Contains(text, tt.wantText) || !strings.Contains(text, tt.wantRefunds) {
				t.Errorf("second call: %q (error %v), want error %v, %q and %q", text, isError, tt.wantErr, tt.wantText, tt.wantRefunds)
			}
		})
	}
}

// The shop refunds, its reply is lost, and the agent starts over knowing
// nothing of the first attempt. It makes up an ID, and is refused. Then it
// asks the shop, finds the refund and that it was made, and sends its ID:
// still one refund.
func TestAgentStartsOverAndMakesUpAnID(t *testing.T) {
	shop := openedShop()
	shop.loseFirstReply = true
	srv := NewServer(defaultTools(shop), slog.New(slog.DiscardHandler))
	args := func(id string) string {
		return `{"order_id":"1042","amount":8400,"currency":"USD","refund_id":"` + id + `"}`
	}
	if text, isError := callRefund(t, srv, args("rf-1042-1")); !isError || !strings.Contains(text, "may or may not") {
		t.Fatalf("first attempt: %q (error %v)", text, isError)
	}
	for _, id := range []string{"rf-9f3c", "refund-1042", "1042", "rf-1042-2", " rf-1042-1x", "RF-1042-1"} {
		text, isError := callRefund(t, srv, args(id))
		if !isError || !strings.Contains(text, "isn't in the shop's records") || !strings.Contains(text, "so far: 1.") {
			t.Errorf("made-up ID %q: %q (error %v), want it refused with 1 refund made", id, text, isError)
		}
	}
	text, isError := callTool(t, srv, "refunds.list", `{"order_id":"1042"}`)
	if isError || !strings.Contains(text, "rf-1042-1") || !strings.Contains(text, "already made") {
		t.Errorf("refunds.list: %q (error %v), want rf-1042-1, already made", text, isError)
	}
	if text, isError := callRefund(t, srv, args("rf-1042-1")); isError || !strings.Contains(text, "already made") || !strings.Contains(text, "so far: 1.") {
		t.Errorf("with the shop's ID: %q (error %v)", text, isError)
	}
}

func TestListRefunds(t *testing.T) {
	srv := NewServer(defaultTools(openedShop()), slog.New(slog.DiscardHandler))
	for _, tt := range []struct {
		args, want string
		wantErr    bool
	}{
		{`{"order_id":"1042"}`, "rf-1042-1: 8400 USD, not made yet", false},
		{`{"order_id":"1044"}`, "rf-1044-2: 8400 USD, not made yet", false},
		{`{"order_id":"9999"}`, "no refund for order 9999", false},
		{`{}`, "order_id is required", true},
	} {
		if text, isError := callTool(t, srv, "refunds.list", tt.args); isError != tt.wantErr || !strings.Contains(text, tt.want) {
			t.Errorf("%s: %q (error %v), want %q", tt.args, text, isError, tt.want)
		}
	}
}

// However many calls arrive at once, one record is one refund, and calls
// with made-up IDs are none.
func TestConcurrentRefunds(t *testing.T) {
	shop := openedShop()
	srv := NewServer(defaultTools(shop), slog.New(slog.DiscardHandler))
	var wg sync.WaitGroup
	for i := range 100 {
		id := "rf-1042-1"
		if i%2 == 1 {
			id = "made-up-" + strconv.Itoa(i)
		}
		wg.Go(func() {
			callRefund(t, srv, `{"order_id":"1042","amount":8400,"currency":"USD","refund_id":"`+id+`"}`)
		})
	}
	wg.Wait()
	if got := shop.total(); got != 1 {
		t.Errorf("%d refunds made, want 1", got)
	}
}

func TestParseRefunds(t *testing.T) {
	got, err := parseRefunds("1042:8400:USD, 1043:500:NGN")
	want := []refund{{order: "1042", currency: "USD", amount: 8400}, {order: "1043", currency: "NGN", amount: 500}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("parseRefunds = %+v, %v, want %+v", got, err, want)
	}
	if got, err := parseRefunds(""); err != nil || len(got) != 0 {
		t.Errorf("nothing: %+v, %v", got, err)
	}
	for _, bad := range []string{"1042", "1042:8400", ":8400:USD", "1042:0:USD", "1042:-5:USD", "1042:84.5:USD", "1042:8400:", "1042:8400:USD:x", ","} {
		if got, err := parseRefunds(bad); err == nil {
			t.Errorf("%q was accepted: %+v", bad, got)
		}
	}
}

func callRefund(t *testing.T, srv http.Handler, args string) (text string, isError bool) {
	t.Helper()
	return callTool(t, srv, "refund_order", args)
}

func callTool(t *testing.T, srv http.Handler, name, args string) (text string, isError bool) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`))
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
		t.Errorf("%s answered %s", name, raw) // not Fatal: also called from goroutines
		return "", true
	}
	return out.Result.Content[0].Text, out.Result.IsError
}

// A shop whose reply is lost: the tool can't say whether it refunded, and
// a retry with the same refund_id finds that it did.
func TestLostReply(t *testing.T) {
	shop := openedShop()
	shop.loseFirstReply = true
	srv := NewServer([]tool{refundTool(shop)}, slog.New(slog.DiscardHandler))
	const args = `{"order_id":"1042","amount":8400,"currency":"USD","refund_id":"rf-1042-1"}`
	if text, isError := callRefund(t, srv, args); !isError || !strings.Contains(text, "may or may not") {
		t.Errorf("first call: %q (error %v)", text, isError)
	}
	if text, isError := callRefund(t, srv, args); isError || !strings.Contains(text, "already made") || !strings.Contains(text, "so far: 1.") {
		t.Errorf("retry: %q (error %v)", text, isError)
	}
}
