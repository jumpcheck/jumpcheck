// Package vecgen generates the committed test vectors of SPEC-formats section 17 (spec/vectors/). It is
// deterministic: test keys are derived from their names, Ed25519 signatures are deterministic, and JCS-S output is
// written byte by byte, so a second party regenerates the same tree (`vecgen -check`).
package vecgen

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Generate builds every vector this generator knows.
func Generate() *Gen {
	g := newGen()
	g.encodingVectors()
	g.sshsigVectors()
	g.fleetA, g.fleetB = g.newFleet("a", 3, 2), g.newFleet("b", 3, 2)
	g.manifestVectors()
	g.topologyVectors()
	g.bundleVectors()
	g.acceptanceVectors()
	g.holderVectors()
	g.ticketVectors()
	g.certVectors()
	g.peerVectors()
	g.leafVectors()
	g.checkpointVectors()
	g.receiptVectors()
	g.heartbeatVectors()
	g.timeresetVectors()
	g.delegationVectors()
	g.accessVectors()
	g.exportVectors()
	g.lateQuestions()
	for _, o := range Objects {
		switch o {
		case "manifest", "topology", "bundle", "acceptance", "holder", "ticket", "certificate", "encoding", "sshsig", "leaf", "checkpoint", "receipt", "answer", "opener", "heartbeat", "timereset", "delegation", "access", "export":
		default:
			g.gap(o, "everything (object not started)")
		}
	}
	g.gap("sshsig", "each edge case also inside a checkpoint vector")
	return g
}

// Write renders the tree into dir.
func Write(dir string) error { return Generate().write(dir) }

// Check regenerates into a temporary directory and compares every generated file with dir, byte for byte.
func Check(dir string) error {
	tmp, err := os.MkdirTemp("", "vecgen-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := Write(tmp); err != nil {
		return err
	}
	var diffs []string
	err = filepath.WalkDir(tmp, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(tmp, p)
		want, _ := os.ReadFile(p)
		got, rerr := os.ReadFile(filepath.Join(dir, rel))
		if rerr != nil || !bytes.Equal(got, want) {
			diffs = append(diffs, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Generated files in dir that the generator no longer writes.
	for _, o := range append(append([]string{}, Objects...), "keys", "context") {
		_ = filepath.WalkDir(filepath.Join(dir, o), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(dir, p)
			if _, serr := os.Stat(filepath.Join(tmp, rel)); serr != nil {
				diffs = append(diffs, filepath.ToSlash(rel)+" (stale)")
			}
			return nil
		})
	}
	if len(diffs) > 0 {
		sort.Strings(diffs)
		return fmt.Errorf("vectors differ from the generator in %d files, first: %s", len(diffs), diffs[0])
	}
	return nil
}

// lateQuestions adds the generator readings found after draft 4 (38 on). They go last so that 1 to 37 keep their
// VQ numbers. Append only: the spec cites readings by number (section 17.5), so a new reading goes at the end and
// no other g.question call may be added anywhere else.
func (g *Gen) lateQuestions() {
	g.question("An array of objects \"sorted by\" a member (topology groups by id, members by node, bundle rules by " +
		"id) that is out of order is field_invalid (a schema rule, as bundle rules-unsorted already read it), unlike a set " +
		"out of order (enc_not_canonical); the spec states the order but no code.")
	g.question("Auth vectors carry `user` in args: the SSH user name exactly as sent, which the publickey signature " +
		"covers. It is an input of its own (the leaf's `user_raw`), so a certificate with no principal or two can " +
		"still reach step 7 of section 13.1; this replaces \"the SSH user name is the certificate's principal\".")
	g.question("Op `apply` applies a bundle envelope to the node whatever the vector's object (a sequence step's input " +
		"is then a bundle): the node verifies it as a bundle load, makes it the bundle in force, and keeps the " +
		"acceptances it carried in its persisted acceptance state (VQ36). Op `load` verifies an object of the vector's " +
		"own kind.")
	g.question("Leaf vectors: the context holds every log of the fleet as stored so far (`logs`: log and leaves, in " +
		"order) and the epoch key files (`key_files`: log, epoch, file). Op `append` presents the next stored leaf and " +
		"checks size, schema, fleet, position, epoch, then, when `args.keystore` holds the audit key and the key file " +
		"exists, the commitments, the record and its evidence. The verifier replays the context logs the same way.")
	g.question("Op `verify` on a leaf takes `args.proof` (`index`, `size`, `path`, `root`, `leaf_hash`): stored bytes " +
		"that do not hash to `leaf_hash` are leaf_hash_mismatch (O4); a proof that does not reach `root` is " +
		"inclusion_invalid (V4).")
	g.question("A break of section 10 in a stored leaf or an opened record (encoding, schema, typ, a record kind in " +
		"the wrong log) is leaf_invalid, as the 10.4 table says; caps stay size_exceeded and a leaf of another fleet " +
		"wrong_fleet. A leaf's epoch must be the log's current epoch; an epoch leaf's epoch must exceed every earlier one.")
	g.question("Section 17.4 names `checkpoint-valid-duplicate-witness-counted-once` with the verdict sig_threshold; " +
		"a refused vector carries class invalid, so it is `checkpoint-invalid-duplicate-witness-counted-once`. A " +
		"checkpoint sequence keeps the last accepted head per log; a step with a larger size carries the consistency " +
		"proof as `args.proof` (array of b64 hashes), and a refused step reports no warnings.")
	g.question("A leaf `produce` vector carries `epoch_key`, `salt`, `log`, `idx`, `epoch` and `fleet` in args and " +
		"the record as input; the output is the exact stored leaf (no state), the known answer of section 17.4.")
	g.question("An auth_ok leaf is checked again (V2) at the record's `t` against the bundle in force named by its log's " +
		"latest clear state, on a copy of the node state without replay or session state; leaf contexts for auth_ok " +
		"carry the ticket context members (manifests, topologies, node, bundle) beside logs and key_files.")
	g.question("`bundle_digest` in a leaf's state is the digest of the bundle payload (the signed bytes), like the genesis " +
		"digest; the auditor bundle carries that bundle under bundles/<node>/<serial>.json and a mismatch is " +
		"auditor_bundle_invalid. The auditor bundle's own checks use the default skew of 60 seconds.")
	g.question("Receipt vectors use op `read`: the controller's check of section 10.6. The context names the reader " +
		"holders (`readers`, holder envelopes, loaded as kept objects so a holder past `not_after` is present but not in " +
		"force), the controller's open offers (`offers`, the request and offer members as the receipt names them) and " +
		"the request ids the ctl log already holds a receipt for (`receipted`). An accepted step receipts its id.")
	g.question("Op `check_receipts` takes the held receipt as input and in args `checkpoint` (a cosigned ctl note, b64) " +
		"and `logged` (the ctl leaves the reader was handed: `leaf`, `key`, `index`, `path`). The held receipt is first " +
		"checked as the controller would have at its own `time`, with itself as the offer; a handed leaf whose path does " +
		"not reach the checkpoint refuses the check. Leaf contexts with `readers` check evidence_read leaves against them.")
}
