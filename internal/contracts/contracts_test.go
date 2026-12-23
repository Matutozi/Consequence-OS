package contracts

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matutozi/consequence-os/internal/config"
	"github.com/matutozi/consequence-os/pkg/verify"
)

// dir holds the saved examples. Go skips folders named testdata when it
// looks for packages, which is why this test lives here and not there.
const dir = "../../testdata/contracts"

// TestContracts checks that every saved example is still accepted. If it
// fails, a change broke a format that receivers or users rely on. Change
// the code back, or give the format a new version; never edit the saved
// examples to make this pass.
func TestContracts(t *testing.T) {
	t.Run("receipts", testReceipts)
	t.Run("configs", testConfigs)
}

// The saved receipts were issued at 10:00 for five minutes.
var checkedAt = time.Date(2026, 12, 14, 10, 1, 0, 0, time.UTC)

// testReceipts verifies each saved receipt the way a receiver does, with
// the published keys: signatures, expiry, audience, tool and arguments.
func testReceipts(t *testing.T) {
	keys, err := verify.ParseJWKS(read(t, filepath.Join(dir, "receipts", "keys.json")))
	if err != nil {
		t.Fatal(err)
	}
	v := &verify.Offline{Keys: keys, Audience: "records-api", Now: func() time.Time { return checkedAt }}
	args := bytes.TrimSpace(read(t, filepath.Join(dir, "receipts", "arguments.json")))

	for _, path := range glob(t, "receipts/v*.json") {
		name := strings.TrimSuffix(filepath.Base(path), ".json") // v0, v1, ...
		t.Run(name, func(t *testing.T) {
			r, err := v.Verify(context.Background(), read(t, path), "records.delete", args)
			if err != nil {
				t.Fatalf("a saved %s receipt is refused: %v", name, err)
			}
			if want := "consequenceos.receipt." + name; r.Type != want {
				t.Errorf("%s.json holds a receipt of type %q, want %q", name, r.Type, want)
			}
		})
	}
}

// testConfigs loads each saved config file as the server does, or as the
// local modes do for a -local file.
func testConfigs(t *testing.T) {
	env := map[string]string{
		"HOME":                             "/home/ada",
		"RECORDS_TOKEN":                    "records-token",
		"CONSEQUENCE_ADMIN_TOKEN":          "admin-token",
		"CONSEQUENCE_SIGNING_KEY_ED25519":  "ed25519-seed",
		"CONSEQUENCE_SIGNING_KEY_MLDSA87":  "mldsa87-seed",
		"CONSEQUENCE_PREVIOUS_KEYS":        string(read(t, filepath.Join(dir, "receipts", "keys.json"))),
		"CONSEQUENCE_DATABASE_URL":         "postgres://consequence@db.example/consequence",
		"CONSEQUENCE_SMTP_URL":             "smtps://approvals@smtp.example:465",
		"CONSEQUENCE_KEY_SUPPORT_BOT":      "support-bot-key",
		"CONSEQUENCE_KEY_BILLING_BOT":      "billing-bot-key",
		"CONSEQUENCE_KEY_RECEIVER_RECORDS": "records-receiver-key",
	}
	lookupEnv := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	for _, path := range glob(t, "config/v*.yaml") {
		t.Run(filepath.Base(path), func(t *testing.T) {
			var err error
			if strings.HasSuffix(path, "-local.yaml") {
				_, err = config.LoadLocal(path, lookupEnv)
			} else {
				_, err = config.LoadEnv(path, lookupEnv)
			}
			if err != nil {
				t.Fatalf("a saved config is refused: %v", err)
			}
		})
	}
}

// glob lists the saved examples matching pattern, and fails if there are
// none: a moved folder must not pass by checking nothing.
func glob(t *testing.T, pattern string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no saved examples match %s in %s (%v)", pattern, dir, err)
	}
	return paths
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
