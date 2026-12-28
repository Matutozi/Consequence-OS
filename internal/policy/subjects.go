package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Subjects names, for each tool, the arguments that say what a call acts
// on, such as order_id for a refund. Two calls with the same values there
// act on the same thing, whatever their other arguments. The engine knows
// nothing of orders: which argument it is comes from the config.
//
// A subject never decides a call. It finds earlier attempts, to warn an
// approver that one of them may already have happened.
type Subjects map[string][]string

// Subject is what one call acts on.
type Subject struct {
	Args string // the arguments' names, e.g. "order_id"; empty when the tool has no subject
	Hash string // a hash of their values; empty when one is missing
}

// WithSubjects sets the tools' subjects. NewEngine checks them.
func WithSubjects(t Subjects) Option {
	return func(e *Engine) { e.subjects = t }
}

func (t Subjects) validate() error {
	for tool, args := range t {
		if strings.TrimSpace(tool) == "" {
			return errors.New("subjects: a tool's name is empty")
		}
		if strings.Contains(tool, "*") {
			return fmt.Errorf("subjects: %q must be a tool's exact name, not a pattern", tool)
		}
		if len(args) == 0 {
			return fmt.Errorf("subjects: %s names no arguments", tool)
		}
		for i, arg := range args {
			if strings.TrimSpace(arg) == "" {
				return fmt.Errorf("subjects: %s: argument %d is empty", tool, i+1)
			}
			if slices.Contains(args[:i], arg) {
				return fmt.Errorf("subjects: %s: %q is listed twice", tool, arg)
			}
			if err := validPath(arg); err != nil {
				return fmt.Errorf("subjects: %s: %q %w", tool, arg, err)
			}
			if slices.Contains(strings.Split(arg, "."), "*") {
				return fmt.Errorf("subjects: %s: %q must name one value, not many", tool, arg)
			}
		}
	}
	return nil
}

// Subject returns what a call acts on. Names match in any letter case, a
// number matches the same digits in a string, and spaces around a string
// don't count: a small variation shouldn't hide an earlier attempt.
func (e *Engine) Subject(tool string, args map[string]any) Subject {
	names := e.subjects[tool]
	if len(names) == 0 {
		return Subject{}
	}
	t := Subject{Args: strings.Join(names, ", ")}
	pairs := make([][2]string, 0, len(names))
	for _, name := range names {
		vals, _ := lookup(args, name, true)
		if len(vals) != 1 { // missing, or there twice in two letter cases
			return t
		}
		v, ok := subjectValue(vals[0])
		if !ok {
			return t
		}
		pairs = append(pairs, [2]string{name, v})
	}
	slices.SortFunc(pairs, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) }) // the config's order doesn't matter
	raw, err := json.Marshal(pairs)
	if err != nil { // strings always marshal
		return t
	}
	sum := sha256.Sum256(raw)
	t.Hash = "sha256:" + hex.EncodeToString(sum[:])
	return t
}

// subjectValue is a single value as text. An object or a list names nothing.
func subjectValue(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		v = strings.TrimSpace(v)
		return v, v != ""
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case json.Number:
		return v.String(), true
	case bool:
		return strconv.FormatBool(v), true
	}
	return "", false
}
