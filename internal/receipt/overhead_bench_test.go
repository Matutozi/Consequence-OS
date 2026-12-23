package receipt

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"testing"
	"time"

	"github.com/matutozi/consequence-os/pkg/verify"
)

// These benchmarks split the cost of a receipt into its parts: signing and
// verifying each of the two signatures, and a whole offline or online check.
// The call is the sample records.delete from examples/policies.yaml.
//
//	go test -run '^$' -bench . -benchmem ./internal/receipt/

const benchArgs = `{"collection":"logs_123","count":5000}`

type benchFixture struct {
	keys    *Keys
	issuer  *Issuer
	input   Input
	encoded []byte
	payload string
	edIn    []byte // what the Ed25519 signature covers
	edSig   []byte
	mlIn    []byte // what the ML-DSA-87 signature covers
	mlSig   []byte
}

func newBenchFixture(b *testing.B) benchFixture {
	b.Helper()
	ed, ml, err := GenerateSeeds()
	if err != nil {
		b.Fatal(err)
	}
	keys, err := LoadKeys(ed, ml)
	if err != nil {
		b.Fatal(err)
	}
	hash, err := verify.ParamsHash([]byte(benchArgs))
	if err != nil {
		b.Fatal(err)
	}
	c := verify.Consequence{Score: 80, Reversibility: verify.ReversibilityNone, Source: verify.SourceConfig}
	f := benchFixture{
		keys:   keys,
		issuer: NewIssuer(keys, "http://127.0.0.1:18080", 5*time.Minute, nil),
		input: Input{
			AgentID: "support-bot", OwnerID: "acme", Tool: "records.delete", ParamsHash: hash,
			Summary: "records.delete with collection, count", Level: "irreversible",
			Policy: "bulk-delete", Audience: "records-api", Consequence: &c,
		},
	}
	if f.encoded, _, err = f.issuer.Issue(f.input); err != nil {
		b.Fatal(err)
	}
	var signed verify.Signed
	if err := json.Unmarshal(f.encoded, &signed); err != nil || len(signed.Signatures) != 2 {
		b.Fatalf("receipt doesn't parse as two signatures: %v", err)
	}
	for _, s := range signed.Signatures {
		in := verify.SigningInput(s.Protected, signed.Payload)
		sig, err := b64.DecodeString(s.Signature)
		if err != nil {
			b.Fatal(err)
		}
		if len(sig) == ed25519.SignatureSize {
			f.edIn, f.edSig = in, sig
		} else {
			f.mlIn, f.mlSig = in, sig
		}
	}
	return f
}

// BenchmarkParamsHash: RFC 8785 canonical form of the arguments, then SHA-256.
func BenchmarkParamsHash(b *testing.B) {
	for b.Loop() {
		if _, err := verify.ParamsHash([]byte(benchArgs)); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkIssue: build the receipt, canonicalize it, sign it with both keys.
func BenchmarkIssue(b *testing.B) {
	f := newBenchFixture(b)
	b.ReportMetric(float64(len(f.encoded)), "receipt-bytes")
	for b.Loop() {
		if _, _, err := f.issuer.Issue(f.input); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignEd25519(b *testing.B) {
	f := newBenchFixture(b)
	for b.Loop() {
		ed25519.Sign(f.keys.ed, f.edIn)
	}
}

func BenchmarkSignMLDSA87(b *testing.B) {
	f := newBenchFixture(b)
	for b.Loop() {
		if _, err := f.keys.mldsa.Sign(nil, f.mlIn, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyEd25519(b *testing.B) {
	f := newBenchFixture(b)
	pub := f.keys.ed.Public().(ed25519.PublicKey)
	for b.Loop() {
		if !ed25519.Verify(pub, f.edIn, f.edSig) {
			b.Fatal("bad signature")
		}
	}
}

func BenchmarkVerifyMLDSA87(b *testing.B) {
	f := newBenchFixture(b)
	pub := f.keys.mldsa.PublicKey()
	for b.Loop() {
		if err := mldsa.Verify(pub, f.mlIn, f.mlSig, nil); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkVerifyOffline: what a receiver can check alone with the
// published keys: encoding, both signatures, lifetime. No single use.
func BenchmarkVerifyOffline(b *testing.B) {
	f := newBenchFixture(b)
	now := time.Now()
	keys := f.keys.receiptKeys(now)
	for b.Loop() {
		if _, err := verify.VerifyOffline(f.encoded, keys, now); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCheckerVerify: the gate's side of POST /v1/receipts/verify
// without HTTP: offline checks, audience, tool, argument hash, and marking
// the receipt used (in memory). Each iteration needs an unused receipt, so
// issuing one is left out of the timing.
func BenchmarkCheckerVerify(b *testing.B) {
	f := newBenchFixture(b)
	checker, err := NewChecker(f.keys, &usedMemory{used: map[string]bool{}}, nil)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		encoded, _, err := f.issuer.Issue(f.input)
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		if _, err := checker.Verify(ctx, "records-api", encoded, "records.delete", []byte(benchArgs)); err != nil {
			b.Fatal(err)
		}
	}
}
