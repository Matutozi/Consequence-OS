package receipt

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/matutozi/consequence-os/pkg/verify"
)

// The tests in this file take the side of someone who holds a genuine
// receipt, or can see one, and tries to stretch it: forge a signature, use it
// for other arguments, use it twice at once, or use it after it expires.
// The basic cases (an edited payload, a missing post-quantum signature,
// another server's keys, another tool or receiver) are in receipt_test.go
// and v1_test.go.

// signAs signs payload with the given private keys while claiming the given
// key IDs, the way an attacker who knows the server's public key IDs (they
// are published) but not its private keys would.
func signAs(t *testing.T, payloadB64, typ string, ed ed25519.PrivateKey, edKid string, ml *mldsa.PrivateKey, mlKid string) []verify.Signature {
	t.Helper()
	edHeader, err := protected(typ, verify.AlgEd25519, edKid)
	if err != nil {
		t.Fatal(err)
	}
	mlHeader, err := protected(typ, verify.AlgMLDSA87, mlKid)
	if err != nil {
		t.Fatal(err)
	}
	mlSig, err := ml.Sign(nil, verify.SigningInput(mlHeader, payloadB64), nil)
	if err != nil {
		t.Fatal(err)
	}
	return []verify.Signature{
		{Protected: edHeader, Signature: b64.EncodeToString(ed25519.Sign(ed, verify.SigningInput(edHeader, payloadB64)))},
		{Protected: mlHeader, Signature: b64.EncodeToString(mlSig)},
	}
}

func TestForgedSignaturesAreRejected(t *testing.T) {
	tests := []struct {
		name    string
		receipt func(t *testing.T, h, attacker harness) []byte
		want    error
	}{
		{
			name: "classical signature stripped",
			receipt: func(t *testing.T, h, _ harness) []byte {
				return mutate(t, h.issue(t, ""), func(s *verify.Signed) { s.Signatures = s.Signatures[1:] })
			},
			want: verify.ErrMalformed,
		},
		{
			name: "no signatures at all",
			receipt: func(t *testing.T, h, _ harness) []byte {
				return mutate(t, h.issue(t, ""), func(s *verify.Signed) { s.Signatures = nil })
			},
			want: verify.ErrMalformed,
		},
		{
			name: "re-signed with other keys under this server's key IDs",
			receipt: func(t *testing.T, h, a harness) []byte {
				return mutate(t, h.issue(t, ""), func(s *verify.Signed) {
					s.Signatures = signAs(t, s.Payload, verify.MediaType, a.keys.ed, h.keys.edKid, a.keys.mldsa, h.keys.mldsaID)
				})
			},
			want: verify.ErrBadSignature,
		},
		{
			name: "genuine Ed25519, forged ML-DSA-87",
			receipt: func(t *testing.T, h, a harness) []byte {
				return mutate(t, h.issue(t, ""), func(s *verify.Signed) {
					s.Signatures[1] = signAs(t, s.Payload, verify.MediaType, a.keys.ed, h.keys.edKid, a.keys.mldsa, h.keys.mldsaID)[1]
				})
			},
			want: verify.ErrBadSignature,
		},
		{
			name: "forged Ed25519, genuine ML-DSA-87",
			receipt: func(t *testing.T, h, a harness) []byte {
				return mutate(t, h.issue(t, ""), func(s *verify.Signed) {
					s.Signatures[0] = signAs(t, s.Payload, verify.MediaType, a.keys.ed, h.keys.edKid, a.keys.mldsa, h.keys.mldsaID)[0]
				})
			},
			want: verify.ErrBadSignature,
		},
		{
			name: "signatures moved onto an edited payload",
			receipt: func(t *testing.T, h, _ harness) []byte {
				genuine := h.issue(t, "")
				other := payloadOf(t, h.issue(t, "ada@acme.example")) // a second genuine payload
				other["approved_by"] = "mallory@acme.example"
				edited := h.signPayload(t, other, verify.MediaType)
				return mutate(t, edited, func(s *verify.Signed) {
					var g verify.Signed
					_ = json.Unmarshal(genuine, &g)
					s.Signatures = g.Signatures
				})
			},
			want: verify.ErrBadSignature,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, attacker := newHarness(t), newHarness(t)
			_, err := h.checker.Verify(context.Background(), "records-api", tt.receipt(t, h, attacker), "purchase_order.confirm", []byte(args))
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// A receipt binds the canonical form of the arguments. Writing the same
// arguments another way still verifies; changing what they say does not.
func TestReceiptBindsWhatTheArgumentsSay(t *testing.T) {
	tests := []struct {
		name string
		args string
		ok   bool
	}{
		{"keys in another order", `{"po":"00231","amount":4800}`, true},
		{"extra whitespace", ` { "amount" : 4800 , "po" : "00231" } `, true},
		{"a character escaped", `{"amount":4800,"po":"\u00300231"}`, true},
		{"the number in exponent form", `{"amount":4.8e3,"po":"00231"}`, true},

		{"a duplicate key with a larger amount", `{"amount":4800,"po":"00231","amount":48000}`, false},
		{"an extra argument", `{"amount":4800,"po":"00231","notify":"mallory@example.com"}`, false},
		{"a key in another case", `{"Amount":4800,"po":"00231"}`, false},
		{"the number as a string", `{"amount":"4800","po":"00231"}`, false},
		{"a second JSON value after the first", `{"amount":4800,"po":"00231"} {"amount":1}`, false},
		{"an escape that changes a character", `{"amount":4800,"po":"\u00310231"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			_, err := h.checker.Verify(context.Background(), "records-api", h.issue(t, ""), "purchase_order.confirm", []byte(tt.args))
			if tt.ok && err != nil {
				t.Errorf("same arguments written differently: err = %v", err)
			}
			if !tt.ok && !errors.Is(err, verify.ErrParamsMismatch) {
				t.Errorf("err = %v, want ErrParamsMismatch", err)
			}
		})
	}
}

// Many requests carrying the same receipt at the same moment: exactly one
// goes through.
func TestConcurrentUseOfOneReceipt(t *testing.T) {
	h := newHarness(t)
	receipt := h.issue(t, "")
	const n = 32
	var (
		wg              sync.WaitGroup
		mu              sync.Mutex
		accepted, spent int
	)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := h.checker.Verify(context.Background(), "records-api", receipt, "purchase_order.confirm", []byte(args))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				accepted++
			case errors.Is(err, verify.ErrAlreadyUsed):
				spent++
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if accepted != 1 || spent != n-1 {
		t.Errorf("accepted %d, refused as used %d; want 1 and %d", accepted, spent, n-1)
	}
}

// A receipt is good until its expiry and not a moment after, however it is
// replayed.
func TestReceiptLifetime(t *testing.T) {
	tests := []struct {
		name    string
		advance time.Duration
		want    error
	}{
		{"just issued", 0, nil},
		{"a second before expiry", 5*time.Minute - time.Second, nil},
		{"at expiry", 5 * time.Minute, verify.ErrExpired},
		{"a day later", 24 * time.Hour, verify.ErrExpired},
		{"presented before it was issued", -time.Hour, verify.ErrNotYetValid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			receipt := h.issue(t, "")
			*h.clock = h.clock.Add(tt.advance)
			_, err := h.checker.Verify(context.Background(), "records-api", receipt, "purchase_order.confirm", []byte(args))
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}
