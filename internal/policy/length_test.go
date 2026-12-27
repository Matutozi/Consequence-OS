package policy

import (
	"context"
	"strings"
	"testing"
)

// itemList returns a list argument with n items, as the JSON decoder would.
func itemList(n int) []any {
	items := make([]any, n)
	for i := range items {
		items[i] = "id"
	}
	return items
}

func TestListLength(t *testing.T) {
	tests := []struct {
		op    Op
		below bool // 99 items, against a value of 100
		at    bool // 100
		above bool // 101
	}{
		{OpLenGt, false, false, true},
		{OpLenGte, false, true, true},
		{OpLenLt, true, false, false},
		{OpLenLte, true, true, false},
	}
	for _, tt := range tests {
		t.Run(string(tt.op), func(t *testing.T) {
			c := Condition{Arg: "ids", Op: tt.op, Value: 100}
			if err := c.validate(); err != nil {
				t.Fatalf("validate: %v", err)
			}
			for n, want := range map[int]bool{99: tt.below, 100: tt.at, 101: tt.above} {
				if got := c.matches(map[string]any{"ids": itemList(n)}); got != want {
					t.Errorf("%d items: matches = %v, want %v", n, got, want)
				}
			}
			// Only a list has a length, whichever way the rule judges it.
			for name, args := range map[string]map[string]any{
				"missing": {},
				"null":    {"ids": nil},
				"text":    {"ids": "a,b,c"},
				"number":  {"ids": 100.0},
				"object":  {"ids": map[string]any{"a": 1}},
			} {
				if c.holds(args, false) || c.holds(args, true) {
					t.Errorf("%s: matched, want no match", name)
				}
			}
		})
	}
	if !(Condition{Arg: "ids", Op: OpLenLte, Value: 0}).matches(map[string]any{"ids": []any{}}) {
		t.Error("an empty list should have length 0")
	}
}

func TestListLengthValidation(t *testing.T) {
	for name, value := range map[string]any{
		"text": "100", "missing": nil, "negative": -1, "fraction": 1.5, "list": []any{1},
	} {
		t.Run(name, func(t *testing.T) {
			err := Condition{Arg: "ids", Op: OpLenGt, Value: value}.validate()
			if err == nil || !strings.Contains(err.Error(), "needs a whole number") {
				t.Errorf("err = %v, want it to ask for a whole number", err)
			}
		})
	}
	if err := (Condition{Arg: "ids", Op: OpLenGt, Value: 1, Fold: true}).validate(); err == nil {
		t.Error("fold with len_gt: want an error")
	}
	for _, fact := range []string{FactScore, FactTargets} {
		err := validateFact(Condition{Arg: fact, Op: OpLenGt, Value: 1})
		if err == nil || !strings.Contains(err.Error(), "only under when") {
			t.Errorf("len_gt on %s: err = %v, want it refused", fact, err)
		}
	}
}

// An allow rule needs every list a path finds to fit; an ask rule needs one.
func TestListLengthOnPaths(t *testing.T) {
	args := map[string]any{"batches": []any{
		map[string]any{"ids": itemList(2)},
		map[string]any{"ids": itemList(101)},
	}}
	if (Condition{Arg: "batches.*.ids", Op: OpLenLte, Value: 100}).holds(args, false) {
		t.Error("allow: one batch over the limit rode along with a small one")
	}
	if !(Condition{Arg: "batches.*.ids", Op: OpLenGt, Value: 100}).holds(args, true) {
		t.Error("ask: missed the batch over the limit")
	}
}

// The two ways to write a cutoff, right at it and one over.
func TestListLengthCutoff(t *testing.T) {
	engine := func(rules ...Rule) *Engine {
		t.Helper()
		e, err := NewEngine(rules, nil)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	allowSmall := engine(Rule{Name: "small", Tool: "records.delete", Action: ActionAllow, When: Conditions{
		{Arg: "ids", Op: OpLenGte, Value: 1}, {Arg: "ids", Op: OpLenLte, Value: 100}}})
	askBulk := engine(
		Rule{Name: "bulk", Tool: "records.delete", Action: ActionAsk, When: Conditions{{Arg: "ids", Op: OpLenGt, Value: 100}}},
		Rule{Name: "rest", Tool: "records.delete", Action: ActionAllow})
	tests := []struct {
		name   string
		engine *Engine
		args   map[string]any
		want   Action
		rule   string
	}{
		{"allow small: at the cutoff", allowSmall, map[string]any{"ids": itemList(100)}, ActionAllow, "small"},
		{"allow small: one over", allowSmall, map[string]any{"ids": itemList(101)}, ActionAsk, DefaultRule},
		{"allow small: empty", allowSmall, map[string]any{"ids": []any{}}, ActionAsk, DefaultRule},
		{"allow small: not a list", allowSmall, map[string]any{"ids": "a,b,c"}, ActionAsk, DefaultRule},
		{"allow small: other letter case", allowSmall, map[string]any{"IDs": itemList(1)}, ActionAsk, DefaultRule},
		{"ask bulk: at the cutoff", askBulk, map[string]any{"ids": itemList(100)}, ActionAllow, "rest"},
		{"ask bulk: one over", askBulk, map[string]any{"ids": itemList(101)}, ActionAsk, "bulk"},
		{"ask bulk: other letter case", askBulk, map[string]any{"IDs": itemList(101)}, ActionAsk, "bulk"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := tt.engine.Decide(context.Background(), Call{Tool: "records.delete", Args: tt.args}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if d.Action != tt.want || d.Rule != tt.rule {
				t.Errorf("got %s by %s, want %s by %s", d.Action, d.Rule, tt.want, tt.rule)
			}
		})
	}
}
