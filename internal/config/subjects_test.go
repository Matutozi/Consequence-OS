package config

import (
	"strings"
	"testing"
)

func TestSubjects(t *testing.T) {
	env := baseEnv(map[string]string{"KEY_SUPPORT": "secret-1"})
	cfg, err := Parse([]byte(validYAML+"subjects:\n  refund_order: [order_id]\n"), env)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := cfg.NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	if got := engine.Subject("refund_order", map[string]any{"order_id": "1042"}); got.Args != "order_id" || got.Hash == "" {
		t.Errorf("subject = %+v", got)
	}
	if _, err := Parse([]byte(validYAML+"subjects:\n  refund_order: []\n"), env); err == nil || !strings.Contains(err.Error(), "refund_order") {
		t.Errorf("no arguments: err = %v, want one naming the tool", err)
	}
	local := "state_dir: /tmp/x\nsubjects: { refund_order: [] }\n"
	if _, err := ParseLocal([]byte(local), env); err == nil || !strings.Contains(err.Error(), "refund_order") {
		t.Errorf("local mode: err = %v, want one naming the tool", err)
	}
}
