// Package merkle is the RFC 6962 / RFC 9162 Merkle tree of the audit logs (SPEC-formats.md sections 10 and 11):
// leaf and interior hashes, the tree head, and inclusion and consistency proofs, both produced and verified.
//
// The verifiers follow RFC 9162 sections 2.1.3.2 and 2.1.4.2 step by step. Two edges RFC 9162 leaves to the caller
// are fixed here: a consistency proof between equal sizes is empty and the heads must be equal; a consistency proof
// from size 0 is empty and always holds (an empty log is a prefix of every log).
package merkle

import (
	"crypto/sha256"
	"errors"
	"math/bits"
)

// Hash is a SHA-256 tree hash.
type Hash = [32]byte

// ErrProof is returned by every failed check; the caller maps it to inclusion_invalid or checkpoint_inconsistent.
var ErrProof = errors.New("merkle: proof does not verify")

// LeafHash is SHA-256(0x00 || leaf).
func LeafHash(leaf []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(leaf)
	var out Hash
	h.Sum(out[:0])
	return out
}

// NodeHash is SHA-256(0x01 || left || right).
func NodeHash(left, right Hash) Hash {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(left[:])
	h.Write(right[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

// EmptyRoot is the head of a tree of size 0, SHA-256 of the empty string.
func EmptyRoot() Hash { return sha256.Sum256(nil) }

// split is the largest power of two strictly below n (n >= 2).
func split(n uint64) uint64 { return 1 << (bits.Len64(n-1) - 1) }

// Root is MTH over the leaf hashes.
func Root(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return EmptyRoot()
	case 1:
		return leaves[0]
	}
	k := split(uint64(len(leaves)))
	return NodeHash(Root(leaves[:k]), Root(leaves[k:]))
}

// InclusionProof is PATH(m, D[n]) of RFC 9162 section 2.1.3.1, leaf to root.
func InclusionProof(leaves []Hash, m uint64) ([]Hash, error) {
	if m >= uint64(len(leaves)) {
		return nil, ErrProof
	}
	return path(m, leaves), nil
}

func path(m uint64, d []Hash) []Hash {
	if len(d) <= 1 {
		return nil
	}
	k := split(uint64(len(d)))
	if m < k {
		return append(path(m, d[:k]), Root(d[k:]))
	}
	return append(path(m-k, d[k:]), Root(d[:k]))
}

// ConsistencyProof is PROOF(m, D[n]) of RFC 9162 section 2.1.4.1; empty when m is 0 or m equals n.
func ConsistencyProof(leaves []Hash, m uint64) ([]Hash, error) {
	n := uint64(len(leaves))
	if m > n {
		return nil, ErrProof
	}
	if m == 0 || m == n {
		return nil, nil
	}
	return subproof(m, leaves, true), nil
}

func subproof(m uint64, d []Hash, b bool) []Hash {
	n := uint64(len(d))
	if m == n {
		if b {
			return nil
		}
		return []Hash{Root(d)}
	}
	k := split(n)
	if m <= k {
		return append(subproof(m, d[:k], b), Root(d[k:]))
	}
	return append(subproof(m-k, d[k:], false), Root(d[:k]))
}

// VerifyInclusion checks that leaf hash h sits at index in a tree of size with head root (RFC 9162 2.1.3.2).
func VerifyInclusion(index, size uint64, h Hash, proof []Hash, root Hash) error {
	if index >= size {
		return ErrProof
	}
	fn, sn, r := index, size-1, h
	for _, p := range proof {
		if sn == 0 {
			return ErrProof
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || r != root {
		return ErrProof
	}
	return nil
}

// VerifyConsistency checks that the tree of size1 with head root1 is a prefix of the tree of size2 with head root2
// (RFC 9162 2.1.4.2, with the equal-size and size-0 edges of the package comment).
func VerifyConsistency(size1, size2 uint64, root1, root2 Hash, proof []Hash) error {
	switch {
	case size1 > size2:
		return ErrProof
	case size1 == size2:
		if len(proof) != 0 || root1 != root2 {
			return ErrProof
		}
		return nil
	case size1 == 0:
		if len(proof) != 0 {
			return ErrProof
		}
		return nil
	case len(proof) == 0:
		return ErrProof
	}
	if size1&(size1-1) == 0 {
		proof = append([]Hash{root1}, proof...)
	}
	fn, sn := size1-1, size2-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return ErrProof
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if fr != root1 || sr != root2 || sn != 0 {
		return ErrProof
	}
	return nil
}

// Frontier is a tree kept as its perfect subtrees, largest first (a compact range from 0): appending a leaf and
// taking the root cost O(log n), without the leaf hashes.
type Frontier struct {
	size  uint64
	nodes []Hash // one per set bit of size, from the most significant
}

// Size is the number of leaves appended.
func (f *Frontier) Size() uint64 { return f.size }

// Append adds a leaf hash.
func (f *Frontier) Append(h Hash) {
	for b := uint64(1); f.size&b != 0; b <<= 1 { // merge the subtrees the carry closes
		h = NodeHash(f.nodes[len(f.nodes)-1], h)
		f.nodes = f.nodes[:len(f.nodes)-1]
	}
	f.nodes = append(f.nodes, h)
	f.size++
}

// Root is MTH over the appended leaves: the subtrees folded from the right (RFC 9162 splits at the largest power
// of two below n, which is the leftmost subtree).
func (f *Frontier) Root() Hash {
	if f.size == 0 {
		return EmptyRoot()
	}
	r := f.nodes[len(f.nodes)-1]
	for i := len(f.nodes) - 2; i >= 0; i-- {
		r = NodeHash(f.nodes[i], r)
	}
	return r
}

// Clone is an independent copy.
func (f *Frontier) Clone() Frontier {
	return Frontier{size: f.size, nodes: append([]Hash(nil), f.nodes...)}
}
