package merkle

import (
	"fmt"
	"testing"

	"golang.org/x/mod/sumdb/tlog"
)

// The independent implementation: golang.org/x/mod/sumdb/tlog hashes trees per RFC 6962 (0x00 leaf, 0x01 node
// prefixes). Every head and every proof this package makes must equal tlog's, for every size and index up to 70.

type store struct{ h []tlog.Hash }

func (s *store) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		out[i] = s.h[x]
	}
	return out, nil
}

func build(n int) ([]Hash, *store) {
	var leaves []Hash
	s := &store{}
	for i := 0; i < n; i++ {
		data := []byte(fmt.Sprintf("leaf %d", i))
		hs, err := tlog.StoredHashes(int64(i), data, s)
		if err != nil {
			panic(err)
		}
		s.h = append(s.h, hs...)
		leaves = append(leaves, LeafHash(data))
	}
	return leaves, s
}

func eq(a []Hash, b []tlog.Hash) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != Hash(b[i]) {
			return false
		}
	}
	return true
}

func TestAgainstTlog(t *testing.T) {
	const max = 70
	leaves, s := build(max)
	for n := 1; n <= max; n++ {
		th, err := tlog.TreeHash(int64(n), s)
		if err != nil {
			t.Fatal(err)
		}
		root := Root(leaves[:n])
		if root != Hash(th) {
			t.Fatalf("size %d: head differs from tlog", n)
		}
		for m := 0; m < n; m++ {
			p, err := InclusionProof(leaves[:n], uint64(m))
			if err != nil {
				t.Fatal(err)
			}
			tp, err := tlog.ProveRecord(int64(n), int64(m), s)
			if err != nil {
				t.Fatal(err)
			}
			if !eq(p, tp) {
				t.Fatalf("inclusion %d in %d differs from tlog", m, n)
			}
			if err := VerifyInclusion(uint64(m), uint64(n), leaves[m], p, root); err != nil {
				t.Fatalf("inclusion %d in %d does not verify", m, n)
			}
			if VerifyInclusion(uint64(m), uint64(n), leaves[(m+1)%n], p, root) == nil && n > 1 {
				t.Fatalf("inclusion %d in %d verifies another leaf", m, n)
			}
		}
		for m := 1; m <= n; m++ {
			p, err := ConsistencyProof(leaves[:n], uint64(m))
			if err != nil {
				t.Fatal(err)
			}
			tp, err := tlog.ProveTree(int64(n), int64(m), s)
			if err != nil {
				t.Fatal(err)
			}
			if !eq(p, tp) {
				t.Fatalf("consistency %d to %d differs from tlog", m, n)
			}
			r1 := Root(leaves[:m])
			if err := VerifyConsistency(uint64(m), uint64(n), r1, root, p); err != nil {
				t.Fatalf("consistency %d to %d does not verify", m, n)
			}
			if m < n && VerifyConsistency(uint64(m), uint64(n), LeafHash([]byte("x")), root, p) == nil {
				t.Fatalf("consistency %d to %d verifies a wrong old head", m, n)
			}
		}
	}
}

func TestEdges(t *testing.T) {
	leaves, _ := build(8)
	root := Root(leaves)
	p, _ := InclusionProof(leaves, 3)
	cases := []struct {
		name string
		err  error
	}{
		{"index at size", VerifyInclusion(8, 8, leaves[3], p, root)},
		{"index above size", VerifyInclusion(9, 8, leaves[3], p, root)},
		{"size 0", VerifyInclusion(0, 0, leaves[0], nil, EmptyRoot())},
		{"extra proof node", VerifyInclusion(3, 8, leaves[3], append(p, leaves[0]), root)},
		{"short proof", VerifyInclusion(3, 8, leaves[3], p[:2], root)},
		{"consistency from 0 with a node", VerifyConsistency(0, 8, EmptyRoot(), root, []Hash{leaves[0]})},
		{"consistency equal sizes, other head", VerifyConsistency(8, 8, leaves[0], root, nil)},
		{"consistency shrinking", VerifyConsistency(8, 4, root, Root(leaves[:4]), nil)},
		{"consistency empty proof", VerifyConsistency(4, 8, Root(leaves[:4]), root, nil)},
	}
	for _, c := range cases {
		if c.err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
	if VerifyInclusion(0, 1, leaves[0], nil, leaves[0]) != nil {
		t.Error("size 1: refused")
	}
	if VerifyConsistency(0, 8, EmptyRoot(), root, nil) != nil {
		t.Error("consistency from 0: refused")
	}
	if VerifyConsistency(8, 8, root, root, nil) != nil {
		t.Error("consistency equal sizes: refused")
	}
}

func TestFrontierMatchesRoot(t *testing.T) {
	var f Frontier
	var hs []Hash
	for i := 0; i < 300; i++ {
		if f.Root() != Root(hs) || f.Size() != uint64(len(hs)) {
			t.Fatalf("size %d: frontier root differs", i)
		}
		c := f.Clone()
		h := LeafHash([]byte{byte(i), byte(i >> 8)})
		f.Append(h)
		hs = append(hs, h)
		if c.Size() != uint64(i) {
			t.Fatal("clone shares state")
		}
	}
}
