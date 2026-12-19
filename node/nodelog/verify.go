package nodelog

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jumpcheck/jumpcheck/formats/merkle"
)

// Report is what Verify found in a log directory.
type Report struct {
	Leaves      uint64 // complete lines in leaves.jsonl
	Checkpoints int    // checkpoints whose signature and root were checked
	Covered     uint64 // leaves under the largest good checkpoint
	// Problems, first bad line first. Empty means the log verifies as far as its checkpoints reach.
	Problems []Problem
}

// Problem is one finding. Line is the 1-based line of leaves.jsonl it is about, or 0 when it is about the log as a
// whole (a checkpoint, the hash file, missing leaves at the end).
type Problem struct {
	Line int
	Code string // leaf_changed, leaf_missing, log_truncated, checkpoint_invalid, hashes_invalid, line_torn
	Text string
}

func (r *Report) add(line int, code, format string, a ...any) {
	r.Problems = append(r.Problems, Problem{line, code, fmt.Sprintf(format, a...)})
}

// OK reports a log without problems.
func (r *Report) OK() bool { return len(r.Problems) == 0 }

// Verify checks a log directory with the log's public key alone, no audit key and no node: every line is the leaf
// its position says, the leaves match the hashes the signed checkpoints commit to, and nothing a checkpoint covers
// is missing. It names the first line that was changed (O4), the indices that are missing in the middle and the
// leaves cut off the end (L9), not only that a signature fails.
//
// What it cannot see: leaves appended after the last checkpoint and then removed again, and a log replaced whole
// with an older state together with its checkpoints. Those need the witnesses' cosigned heads (O3, V3).
func Verify(dir, origin string, pub ed25519.PublicKey) (*Report, error) {
	rep := &Report{}
	lines, torn, err := readLeaves(dir)
	if err != nil {
		return nil, err
	}
	rep.Leaves = uint64(len(lines))
	// 1. Every line is the leaf of its position: a line removed from the middle shows as a jump in idx.
	want := int64(0)
	for i, line := range lines {
		idx, _, err := leafHead(line)
		switch {
		case err != nil:
			rep.add(i+1, "leaf_changed", "line %d is not a stored leaf", i+1)
		case idx > want:
			rep.add(i+1, "leaf_missing", "leaves %d to %d are missing before line %d (a deleted segment)", want, idx-1, i+1)
		case idx < want:
			rep.add(i+1, "leaf_changed", "line %d carries index %d, want %d", i+1, idx, want)
		}
		if err == nil {
			want = idx + 1
		} else {
			want++
		}
	}
	if torn {
		rep.add(len(lines)+1, "line_torn", "line %d is incomplete (a write that did not finish)", len(lines)+1)
	}
	// 2. The hash file, as far as a signed checkpoint vouches for it.
	hb, err := os.ReadFile(filepath.Join(dir, hashFile))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	hashes := make([]merkle.Hash, len(hb)/32)
	for i := range hashes {
		copy(hashes[i][:], hb[i*32:])
	}
	cps, err := checkpoints(dir)
	if err != nil {
		return nil, err
	}
	for _, cp := range cps {
		size, root, err := checkNote(cp.note, origin, pub)
		switch {
		case err != nil:
			rep.add(0, "checkpoint_invalid", "checkpoint %d: %v", cp.size, err)
		case size != cp.size:
			rep.add(0, "checkpoint_invalid", "checkpoint file %d holds a head of size %d", cp.size, size)
		case size > uint64(len(hashes)):
			rep.add(0, "hashes_invalid", "the hash file holds %d leaves, checkpoint %d needs %d", len(hashes), size, size)
		case merkle.Root(hashes[:size]) != root:
			rep.add(0, "hashes_invalid", "the hash file does not give the root of checkpoint %d", size)
		default:
			rep.Checkpoints++
			rep.Covered = size
		}
	}
	// 3. Each leaf against its vouched hash: the first line that differs is the first bad line.
	for i := uint64(0); i < rep.Covered && i < uint64(len(lines)); i++ {
		if merkle.LeafHash(lines[i]) != hashes[i] {
			rep.add(int(i)+1, "leaf_changed", "line %d (leaf %d) was changed after checkpoint %d was signed", i+1, i, rep.Covered)
		}
	}
	if rep.Covered > uint64(len(lines)) {
		rep.add(0, "log_truncated", "leaves %d to %d are missing: the log ends before its checkpoint of size %d",
			len(lines), rep.Covered-1, rep.Covered)
	}
	// first bad line first, whole-log findings after
	sortProblems(rep.Problems)
	return rep, nil
}

func sortProblems(ps []Problem) {
	key := func(p Problem) int {
		if p.Line == 0 {
			return int(^uint(0) >> 1)
		}
		return p.Line
	}
	for i := 1; i < len(ps); i++ { // insertion sort: stable, and the list is short
		for j := i; j > 0 && key(ps[j]) < key(ps[j-1]); j-- {
			ps[j], ps[j-1] = ps[j-1], ps[j]
		}
	}
}
