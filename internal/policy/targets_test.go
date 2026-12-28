package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

// Calls about the same thing have the same target, whatever else differs.
func TestTarget(t *testing.T) {
	e, err := NewEngine(nil, nil, WithTargets(Targets{
		"refund": {"order_id"}, "move": {"to.id", "from.id"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	target := func(tool, args string) Target {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(args), &m); err != nil {
			t.Fatal(err)
		}
		return e.Target(tool, m)
	}
	base := target("refund", `{"order_id":"1042","refund_id":"a","amount":8400}`)
	if base.Args != "order_id" || !strings.HasPrefix(base.Hash, "sha256:") || strings.Contains(base.Hash, "1042") {
		t.Fatalf("target = %+v, want order_id and a hash", base)
	}
	tests := []struct {
		name, args string
		same       bool
	}{
		{"another ID and amount", `{"order_id":"1042","refund_id":"b","amount":1}`, true},
		{"a number for a string", `{"order_id":1042}`, true},
		{"spaces around it", `{"order_id":" 1042 "}`, true},
		{"the name in another case", `{"Order_ID":"1042"}`, true},
		{"another order", `{"order_id":"1043"}`, false},
	}
	for _, tt := range tests {
		if got := target("refund", tt.args); (got.Hash == base.Hash) != tt.same || got.Hash == "" {
			t.Errorf("%s: %+v, want the same target = %v", tt.name, got, tt.same)
		}
	}
	// Nothing to go on: no hash, rather than one that matches every such call.
	for _, args := range []string{`{}`, `{"order_id":null}`, `{"order_id":" "}`, `{"order_id":{"a":1}}`, `{"order_id":["1042"]}`} {
		if got := target("refund", args); got.Args != "order_id" || got.Hash != "" {
			t.Errorf("%s: %+v, want no hash", args, got)
		}
	}
	if got := target("other", `{"order_id":"1042"}`); got != (Target{}) {
		t.Errorf("a tool with no target: %+v", got)
	}
	// Every argument counts, and values can't slide from one to the other.
	a, b := target("move", `{"from":{"id":"1"},"to":{"id":"2"}}`), target("move", `{"from":{"id":"2"},"to":{"id":"1"}}`)
	if a.Hash == "" || a.Hash == b.Hash || a.Args != "to.id, from.id" {
		t.Errorf("two arguments: %+v and %+v", a, b)
	}
	if got := target("move", `{"from":{"id":"1"}}`); got.Hash != "" {
		t.Errorf("one of two arguments missing: %+v", got)
	}
}

func TestTargetsValidation(t *testing.T) {
	for _, tt := range []struct {
		name    string
		targets Targets
		want    string
	}{
		{"no arguments", Targets{"refund": nil}, "names no arguments"},
		{"empty argument", Targets{"refund": {" "}}, "empty"},
		{"listed twice", Targets{"refund": {"id", "id"}}, "twice"},
		{"bad path", Targets{"refund": {"a..b"}}, "empty part"},
		{"many values", Targets{"refund": {"items.*.id"}}, "one value"},
		{"no tool", Targets{"": {"id"}}, "tool"},
		{"a tool pattern", Targets{"refund*": {"id"}}, "exact name"},
	} {
		if _, err := NewEngine(nil, nil, WithTargets(tt.targets)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.want)
		}
	}
}
