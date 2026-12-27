package policy

import (
	"context"
	"testing"
)

func TestWhy(t *testing.T) {
	allowSmall := Rule{Name: "small", Tool: "*", Action: ActionAllow, When: Conditions{
		{Arg: "ids", Op: OpLenGte, Value: 1}, {Arg: "ids", Op: OpLenLte, Value: 20}}}
	allowInternal := Rule{Name: "internal", Tool: "*", Action: ActionAllow, When: Conditions{
		{Arg: "ids", Op: OpLenLte, Value: 20}, {Arg: "place", Op: OpEq, Value: "here"}}}
	askBulk := Rule{Name: "bulk", Tool: "*", Action: ActionAsk, When: Conditions{{Arg: "ids", Op: OpLenGt, Value: 20}}}
	number := func(action Action, op Op) Rule {
		return Rule{Name: "n", Tool: "*", Action: action, When: Conditions{{Arg: "count", Op: op, Value: 50}}}
	}
	askAll := Rule{Name: "all", Tool: "*", Action: ActionAsk}
	otherAgent := allowSmall
	otherAgent.Agents = []string{"someone-else"}

	ids := func(n int) map[string]any { return map[string]any{"ids": itemList(n)} }
	count := func(v any) map[string]any { return map[string]any{"count": v} }
	tests := []struct {
		name  string
		rules []Rule
		tool  string
		args  map[string]any
		want  string
	}{
		{"missed an allow", []Rule{allowSmall}, "t", ids(250), `ids has 250 items, over the limit of 20 in rule "small"`},
		{"one over", []Rule{allowSmall}, "t", ids(21), `ids has 21 items, over the limit of 20 in rule "small"`},
		{"empty list", []Rule{allowSmall}, "t", ids(0), `ids has 0 items, under the minimum of 1 in rule "small"`},
		{"missed an allow, then an ask matched", []Rule{allowSmall, askAll}, "t", ids(21), `ids has 21 items, over the limit of 20 in rule "small"`},
		{"an allow after the ask had no say", []Rule{askAll, allowSmall}, "t", ids(21), ""},
		{"matched an ask", []Rule{askBulk}, "t", ids(250), "ids has 250 items, over the limit of 20"},
		{"matched an ask in another letter case", []Rule{askBulk}, "t", map[string]any{"IDs": itemList(21)}, "ids has 21 items, over the limit of 20"},
		{"one item", []Rule{{Name: "r", Tool: "*", Action: ActionAsk, When: Conditions{{Arg: "ids", Op: OpLenGte, Value: 1}}}}, "t", ids(1), "ids has 1 item, at or over 1"},

		{"number: allow lte", []Rule{number(ActionAllow, OpLte)}, "t", count(1000000.0), `count is 1000000, over the limit of 50 in rule "n"`},
		{"number: allow lt", []Rule{number(ActionAllow, OpLt)}, "t", count(50.0), `count is 50, at or over 50 in rule "n"`},
		{"number: allow gte", []Rule{number(ActionAllow, OpGte)}, "t", count(49.5), `count is 49.5, under the minimum of 50 in rule "n"`},
		{"number: allow gt", []Rule{number(ActionAllow, OpGt)}, "t", count(50.0), `count is 50, at or under 50 in rule "n"`},
		{"number: ask gt", []Rule{number(ActionAsk, OpGt)}, "t", count(51.0), "count is 51, over the limit of 50"},
		{"number: ask lt", []Rule{number(ActionAsk, OpLt)}, "t", count(1.0), "count is 1, under the minimum of 50"},
		{"number in a prompt's text", []Rule{number(ActionAllow, OpLte), askAll}, "prompt:p", count("51"), `count is 51, over the limit of 50 in rule "n"`},

		// The size wasn't the only reason, or not a reason at all.
		{"another condition failed too", []Rule{allowInternal}, "t", map[string]any{"ids": itemList(21), "place": "there"}, ""},
		{"only another condition failed", []Rule{allowInternal}, "t", map[string]any{"ids": itemList(1), "place": "there"}, ""},
		{"another agent's rule", []Rule{otherAgent}, "t", ids(21), ""},
		{"not a list", []Rule{allowSmall}, "t", map[string]any{"ids": "a,b,c"}, ""},
		{"missing", []Rule{allowSmall}, "t", map[string]any{}, ""},
		{"no rules", nil, "t", ids(21), ""},
		{"allowed", []Rule{allowSmall}, "t", ids(20), ""},
		{"denied", []Rule{number(ActionDeny, OpGt)}, "t", count(51.0), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := NewEngine(tt.rules, nil)
			if err != nil {
				t.Fatal(err)
			}
			d, err := e.Decide(context.Background(), Call{AgentID: "a", Tool: tt.tool, Args: tt.args}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if d.Why != tt.want {
				t.Errorf("Why = %q, want %q (decided %s by %s)", d.Why, tt.want, d.Action, d.Rule)
			}
		})
	}
}
