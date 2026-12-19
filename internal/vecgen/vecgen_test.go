package vecgen

import (
	"path/filepath"
	"runtime"
	"testing"
)

// TestCommittedVectorsMatchGenerator fails when spec/vectors is not exactly what the generator writes: a hand edit,
// a generator change without regeneration (`go run ./cmd/vecgen`), or a non-deterministic output.
func TestCommittedVectorsMatchGenerator(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	dir := filepath.Join(filepath.Dir(file), "..", "..", "spec", "vectors")
	if err := Check(dir); err != nil {
		t.Fatal(err)
	}
}

// TestDeterministic generates twice in memory and compares every vector file.
func TestDeterministic(t *testing.T) {
	a, b := Generate(), Generate()
	if len(a.vecs) != len(b.vecs) {
		t.Fatal("vector count differs between runs")
	}
	for i := range a.vecs {
		if string(a.vecs[i].file()) != string(b.vecs[i].file()) || string(a.vecs[i].expected()) != string(b.vecs[i].expected()) {
			t.Fatalf("%s differs between runs", a.vecs[i].ID())
		}
	}
}

// TestEdwardsArithmetic checks the generator's own curve code against crypto/ed25519 and the torsion set.
func TestEdwardsArithmetic(t *testing.T) {
	kr := newKeyring()
	edSelfTest(kr.Ed("arith", "test"))
	tor := torsion()
	for i, p := range tor {
		if !p.mul(bigInt(8)).eq(edO) {
			t.Fatalf("torsion point %d is not of small order", i)
		}
	}
}
