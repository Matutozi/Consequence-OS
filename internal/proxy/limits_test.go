package proxy

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/matutozi/consequence-os/internal/policy"
	"github.com/matutozi/consequence-os/internal/store"
)

func deleteCall(amount string) string {
	return call("records.delete", `{"collection":"logs_1","amount":`+amount+`}`)
}

// outcome sends one call and says what happened to it.
func (f fixture) outcome(t *testing.T, body string) string {
	t.Helper()
	before := f.up.count()
	rec := f.do(http.MethodPost, body, nil)
	switch {
	case f.up.count() > before:
		return "forwarded"
	case strings.Contains(rec.Body.String(), "Blocked by ConsequenceOS"):
		return "blocked"
	case strings.Contains(rec.Body.String(), "Approval pending"):
		return "held"
	}
	return "status " + rec.Body.String()
}

func TestCountLimit(t *testing.T) {
	f := newFixtureWithRules(t, nil, []policy.Rule{
		{Name: "delete-burst", Tool: "records.delete", Limit: &policy.Limit{Max: 2, Per: time.Hour}, Action: policy.ActionDeny},
		{Name: "deletes", Tool: "records.delete", Action: policy.ActionAllow},
	})
	for i, want := range []string{"forwarded", "forwarded", "blocked"} {
		if got := f.outcome(t, deleteCall("10")); got != want {
			t.Fatalf("call %d: %s, want %s", i+1, got, want)
		}
	}
	// A blocked call isn't forwarded, so it doesn't count; an hour later the window has moved on.
	*f.clock = f.clock.Add(time.Hour)
	if got := f.outcome(t, deleteCall("10")); got != "forwarded" {
		t.Errorf("an hour later: %s, want forwarded", got)
	}
}

func TestSumLimit(t *testing.T) {
	f := newFixtureWithRules(t, nil, []policy.Rule{
		{Name: "daily-total", Tool: "records.delete", Limit: &policy.Limit{Sum: "amount", Max: 100, Per: 24 * time.Hour}, Action: policy.ActionAsk},
		{Name: "deletes", Tool: "records.delete", Action: policy.ActionAllow},
	})
	steps := []struct{ amount, want string }{
		{"60", "forwarded"}, // total 60
		{"30", "forwarded"}, // 90
		{"20", "held"},      // would be 110
		{"10", "forwarded"}, // exactly 100 is allowed
		{"0.01", "held"},
	}
	for _, s := range steps {
		if got := f.outcome(t, deleteCall(s.amount)); got != s.want {
			t.Errorf("delete of %s: %s, want %s", s.amount, got, s.want)
		}
	}
}

func TestScheduleRule(t *testing.T) {
	f := newFixtureWithRules(t, nil, []policy.Rule{
		{Name: "after-hours", Tool: "records.delete", Action: policy.ActionAsk,
			Outside: &policy.Schedule{Days: []string{"mon", "tue", "wed", "thu", "fri"}, Hours: "09:00-17:00", Timezone: "UTC"}},
		{Name: "deletes", Tool: "records.delete", Action: policy.ActionAllow},
	})
	// The fixture clock starts on Monday 2 Nov 2026 at 10:00 UTC.
	if got := f.outcome(t, deleteCall("10")); got != "forwarded" {
		t.Errorf("office hours: %s, want forwarded", got)
	}
	*f.clock = f.clock.Add(9 * time.Hour) // 19:00
	if got := f.outcome(t, deleteCall("10")); got != "held" {
		t.Errorf("evening: %s, want held", got)
	}
}

func TestParallelCallsCannotSlipUnderALimit(t *testing.T) {
	f := newFixtureWithRules(t, nil, []policy.Rule{
		{Name: "burst", Tool: "records.delete", Limit: &policy.Limit{Max: 3, Per: time.Hour}, Action: policy.ActionDeny},
		{Name: "deletes", Tool: "records.delete", Action: policy.ActionAllow},
	})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.do(http.MethodPost, deleteCall("10"), nil)
		}()
	}
	wg.Wait()
	if n := f.up.count(); n != 3 {
		t.Errorf("%d calls forwarded, want exactly 3", n)
	}
}

// failingUsage makes usage lookups fail.
type failingUsage struct{ store.Memory }

func (*failingUsage) CountUsage(context.Context, string, string, time.Time, string) (int, float64, error) {
	return 0, 0, errors.New("db down")
}

func TestFailsClosedWhenUsageUnavailable(t *testing.T) {
	f := newFixtureWithRules(t, &failingUsage{Memory: *store.NewMemory()}, []policy.Rule{
		{Name: "burst", Tool: "records.delete", Limit: &policy.Limit{Max: 3, Per: time.Hour}, Action: policy.ActionDeny},
		{Name: "deletes", Tool: "records.delete", Action: policy.ActionAllow},
	})
	rec := f.do(http.MethodPost, deleteCall("10"), nil)
	if rec.Code != http.StatusServiceUnavailable || f.up.count() != 0 {
		t.Errorf("got %d with %d forwarded, want 503 and nothing forwarded", rec.Code, f.up.count())
	}
}

// A negative amount would lower the running total and let later calls
// through, so it is held instead.
func TestNegativeAmountCannotLowerASumLimit(t *testing.T) {
	f := newFixtureWithRules(t, nil, []policy.Rule{
		{Name: "daily-total", Tool: "records.delete", Limit: &policy.Limit{Sum: "amount", Max: 100, Per: 24 * time.Hour}, Action: policy.ActionAsk},
		{Name: "small-deletes", Tool: "records.delete", When: policy.Conditions{{Arg: "amount", Op: policy.OpLte, Value: 50}}, Action: policy.ActionAllow},
	})
	steps := []struct{ amount, want string }{
		{"-100000", "held"},
		{"50", "forwarded"}, // total 50
		{"50", "forwarded"}, // 100
		{"50", "held"},      // would be 150: the negative call took nothing off
	}
	for i, s := range steps {
		if got := f.outcome(t, deleteCall(s.amount)); got != s.want {
			t.Errorf("step %d, delete of %s: %s, want %s", i+1, s.amount, got, s.want)
		}
	}
}

// A limit on a glob covers the whole family of tools together, not each
// tool on its own.
func TestGlobLimitCountsTheWholeFamily(t *testing.T) {
	f := newFixtureWithRules(t, nil, []policy.Rule{
		{Name: "records-daily-total", Tool: "records.*", Limit: &policy.Limit{Sum: "amount", Max: 100, Per: 24 * time.Hour}, Action: policy.ActionAsk},
		{Name: "records", Tool: "records.*", Action: policy.ActionAllow},
	})
	steps := []struct{ tool, want string }{
		{"records.delete", "forwarded"},  // total 40
		{"records.archive", "forwarded"}, // 80
		{"records.purge", "held"},        // would be 120
		{"records.delete", "held"},
	}
	for i, s := range steps {
		if got := f.outcome(t, call(s.tool, `{"amount":40}`)); got != s.want {
			t.Errorf("step %d, %s: %s, want %s", i+1, s.tool, got, s.want)
		}
	}
}

func TestParallelCallsCannotSlipUnderAGlobLimit(t *testing.T) {
	f := newFixtureWithRules(t, nil, []policy.Rule{
		{Name: "burst", Tool: "records.*", Limit: &policy.Limit{Max: 3, Per: time.Hour}, Action: policy.ActionDeny},
		{Name: "delete-burst", Tool: "records.delete", Limit: &policy.Limit{Max: 50, Per: time.Hour}, Action: policy.ActionDeny},
		{Name: "records", Tool: "records.*", Action: policy.ActionAllow},
	})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		tool := []string{"records.delete", "records.archive"}[i%2]
		go func() {
			defer wg.Done()
			f.do(http.MethodPost, call(tool, `{"amount":1}`), nil)
		}()
	}
	wg.Wait()
	if n := f.up.count(); n != 3 {
		t.Errorf("%d calls forwarded, want exactly 3", n)
	}
}

func TestLimitsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	rules := []policy.Rule{
		{Name: "daily-total", Tool: "records.delete", Limit: &policy.Limit{Sum: "amount", Max: 100, Per: 24 * time.Hour}, Action: policy.ActionDeny},
		{Name: "deletes", Tool: "records.delete", Action: policy.ActionAllow},
	}
	st, err := store.OpenFile(dir, store.FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWithRules(t, st, rules)
	if got := f.outcome(t, deleteCall("90")); got != "forwarded" {
		t.Fatalf("before the restart: %s", got)
	}
	st.Close()

	st, err = store.OpenFile(dir, store.FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	f = newFixtureWithRules(t, st, rules)
	if got := f.outcome(t, deleteCall("20")); got != "blocked" {
		t.Errorf("after the restart: %s, want blocked: the 90 already deleted still counts", got)
	}
}
