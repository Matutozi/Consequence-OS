package policy

import (
	"fmt"
	"math"
	"slices"
	"strconv"
)

// This file words why a call asks, when a size decided it: "recipients has
// 250 items, over the limit of 20". It only describes a decision already
// made, and never changes one.
//
// The words are for the person approving, not for the agent: an agent told
// the limit could split one large call into several that fit under it.

// exceeds says how a value stands to a condition's, for the operator that
// holds between them.
var exceeds = map[Op]string{
	OpGt: "over the limit of", OpGte: "at or over", OpLt: "under the minimum of", OpLte: "at or under",
}

// opposite is the operator that holds when a size condition doesn't.
var opposite = map[Op]Op{OpGt: OpLte, OpGte: OpLt, OpLt: OpGte, OpLte: OpGt}

// sizeOp returns how the condition compares a number or a list's length,
// or ok=false when it compares something else.
func (c Condition) sizeOp() (op Op, ok bool) {
	if op, ok := lengthOps[c.Op]; ok {
		return op, true
	}
	return c.Op, ordering(c.Op)
}

// why explains an ask decided by the rule at index matched, or by the
// default when matched is len(e.rules). It is empty when no size was the
// reason.
func (e *Engine) why(c Call, matched int) string {
	if matched < len(e.rules) {
		for _, cond := range e.rules[matched].When {
			op, ok := cond.sizeOp()
			if !ok {
				continue
			}
			vals, _ := lookup(c.Args, cond.Arg, true)
			for _, v := range vals {
				if v = promptValue(v, cond.Op, true); cond.matchValue(v) {
					return cond.describe(v, op)
				}
			}
		}
	}
	// Otherwise the call may have missed an allow rule by its size alone.
	for i := range e.rules[:matched] {
		if why := e.rules[i].missedBySize(c); why != "" {
			return fmt.Sprintf("%s in rule %q", why, e.rules[i].Name)
		}
	}
	return ""
}

// missedBySize says which size kept an allow rule from matching the call,
// or is empty if anything else did too. A rule with a limit allows a call
// only once the limit is passed, so it isn't considered.
func (r *Rule) missedBySize(c Call) string {
	if r.Action != ActionAllow || r.Limit != nil || !matchTool(r.Tool, c.Tool) ||
		len(r.Agents) > 0 && !slices.Contains(r.Agents, c.AgentID) ||
		r.During != nil && !r.During.contains(c.At) ||
		r.Outside != nil && r.Outside.contains(c.At) ||
		!r.Consequence.matchFacts(c.Consequence) {
		return ""
	}
	why := ""
	for _, cond := range r.When {
		if cond.holds(c.Args, false) {
			continue
		}
		miss := cond.missedSize(c.Args)
		if miss == "" {
			return ""
		}
		if why == "" {
			why = miss
		}
	}
	return why
}

// missedSize describes the first value that an allow rule's size condition
// turned down, or is empty when there was no size to compare.
func (c Condition) missedSize(args map[string]any) string {
	op, ok := c.sizeOp()
	if !ok {
		return ""
	}
	vals, _ := lookup(args, c.Arg, false)
	for _, v := range vals {
		v = promptValue(v, c.Op, false)
		if _, sized := c.size(v); sized && !c.matchValue(v) {
			return c.describe(v, opposite[op])
		}
	}
	return ""
}

// size is the number a size condition compares: v itself, or how many
// items it holds.
func (c Condition) size(v any) (float64, bool) {
	if _, isLen := lengthOps[c.Op]; isLen {
		items, ok := v.([]any)
		return float64(len(items)), ok
	}
	return toNumber(v)
}

func (c Condition) describe(v any, op Op) string {
	n, _ := c.size(v)
	limit, _ := toNumber(c.Value)
	verb, unit := "is", ""
	if _, isLen := lengthOps[c.Op]; isLen {
		verb, unit = "has", " items"
		if n == 1 {
			unit = " item"
		}
	}
	return fmt.Sprintf("%s %s %s%s, %s %s", c.Arg, verb, plainNumber(n), unit, exceeds[op], plainNumber(limit))
}

// plainNumber prints 1000000 rather than 1e+06, up to a readable length.
func plainNumber(f float64) string {
	if math.Abs(f) < 1e15 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}
