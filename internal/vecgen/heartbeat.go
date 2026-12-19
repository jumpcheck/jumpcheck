package vecgen

import (
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const nsHeartbeat = "jumpcheck-heartbeat-v1"

// heartbeatVectors: the node's signed status of section 8, judged as the controller judges it (op verify). Sequence
// vectors carry the last accepted heartbeat of each node from step to step; args.proof is the consistency proof from
// the last checkpoint, which the controller takes from the log sync.
func (g *Gen) heartbeatVectors() {
	t := g.newTicketKit()
	a := t.a
	var n1, n3 node
	for _, n := range t.ns {
		switch n.id {
		case "node-1":
			n1 = n
		case "node-3":
			n3 = n
		}
	}
	g.context("heartbeat-a", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(t.g1),
		"manifests": []string{B64(t.g1), B64(t.p2)}, "topologies": []string{B64(t.t1)}})
	var leaves []merkle.Hash
	for i := range 6 {
		leaves = append(leaves, merkle.LeafHash([]byte("heartbeat test leaf "+itoa(i))))
	}
	root := func(n int) string { r := merkle.Root(leaves[:n]); return B64(r[:]) }
	proof := func(from, to int) Obj {
		p, err := merkle.ConsistencyProof(leaves[:to], uint64(from))
		if err != nil {
			panic(err)
		}
		hs := make([]any, len(p))
		for i, h := range p {
			hs[i] = B64(h[:])
		}
		return Obj{"proof": hs}
	}
	base := func(seq, size int) Obj {
		return Obj{"v": 1, "typ": nsHeartbeat, "fleet": a.id, "node": "node-1", "seq": seq, "time": tNow - 5,
			"boot_count": 3, "bundle_serial": 1, "manifest_serial": 2, "topology_serial": 1, "floor": tBIssued,
			"reset_nonce": B64(sum("reset-nonce:node-1")[:16]), "version": "1.1.0",
			"binary_digest": Digest([]byte("jumpcheck-node 1.1.0 linux/amd64")),
			"checkpoint":    Obj{"size": size, "root": root(size)},
			"spool":         Obj{"evidence_from": 0, "bytes": 0, "gaps": 0},
			"flags":         set(), "counters": Obj{"preauth_fail": 2, "refused_replay": 0}}
	}
	sign := func(p Obj, k *Key) []byte {
		pb := Enc(p)
		return Envelope(pb, SSHSig(k, nsHeartbeat, pb, SigOpt{}))
	}
	add := func(class, slug, desc string, in []byte, code string, cases ...string) {
		g.add(&Vector{Object: "heartbeat", Class: class, Slug: slug, Desc: desc, Context: "heartbeat-a", Input: in,
			Reason: code, Cases: cases})
	}
	h1 := base(1, 3)
	add("valid", "minimal", "node-1's heartbeat signed by its host key", sign(h1, n1.host), "", "O5", "W1")
	add("valid", "tpm-and-flags", "with a TPM counter and two flags", sign(h1.with("tpm_counter", 41,
		"flags", set("audit_low", "time_unsynced")), n1.host), "", "O5", "S5")
	add("valid", "empty-counters", "no counter has risen since the start", sign(h1.with("counters", Obj{}), n1.host), "", "O5")
	iso := Obj{"mode": "split", "ns": set("user", "net", "pid", "ipc"), "uid_separated": false, "landlock_abi": 6,
		"seccomp": true}
	add("valid", "isolation", "the isolation its probe showed at start (J12)", sign(h1.with("isolation", iso), n1.host),
		"", "P3")
	add("valid", "isolation-uid-fallback", "the uid fallback, no namespace (J12)", sign(h1.with("isolation",
		iso.with("ns", set()).with("uid_separated", true)), n1.host), "", "P3")
	add("invalid", "isolation-ns-unknown", "a namespace outside the enum (J12)", sign(h1.with("isolation",
		iso.with("ns", set("mnt"))), n1.host), reason.FieldInvalid, "P3")
	add("invalid", "isolation-abi-over", "landlock_abi 256 (J12: at most 255)", sign(h1.with("isolation",
		iso.with("landlock_abi", 256)), n1.host), reason.FieldInvalid, "P3")
	add("invalid", "isolation-no-mode", "isolation without its mode (J12)", sign(h1.with("isolation",
		iso.with("mode", nil)), n1.host), reason.FieldMissing, "P3")
	add("valid", "node-3", "node-3's heartbeat signed by its own host key", sign(h1.with("node", "node-3"), n3.host), "", "O5")
	add("invalid", "unknown-key", "signed by a key no topology member pins", sign(h1, g.kr.Ed("host-stranger", "host")),
		reason.SigKeyUnknown, "O5", "W1")
	add("invalid", "unknown-node", "node-9 is not in the topology", sign(h1.with("node", "node-9"), n1.host), reason.WrongNode, "O5")
	add("invalid", "other-nodes-key", "node-1's heartbeat signed by node-3's host key", sign(h1, n3.host), reason.SigKeyBinding, "O5", "W1")
	add("invalid", "wrong-fleet", "fleet b's id, signed by fleet a's node", sign(h1.with("fleet", t.b.id), n1.host), reason.WrongFleet, "W1")
	add("invalid", "wrong-namespace", "signed in the bundle namespace", Envelope(Enc(h1), SSHSig(n1.host, nsBundle, Enc(h1), SigOpt{})),
		reason.SigNamespace, "W2")
	add("invalid", "wrong-typ", "typ is the time reset's", sign(h1.with("typ", nsTimeReset), n1.host), reason.TypeMismatch, "W1")
	add("invalid", "unknown-critical", "crit names a member this verifier does not know", sign(h1.with("crit", set("uptime"),
		"uptime", 7), n1.host), reason.UnknownCritical, "W3")
	for _, c := range critCases()[1:] {
		add("invalid", c.slug, "a heartbeat with "+c.desc, sign(c.mod(h1), n1.host), c.code, "W3")
	}
	add("invalid", "unknown-counter", "a counter name not in data/counters.toml", sign(h1.with("counters",
		Obj{"open_sessions": 1}), n1.host), reason.FieldInvalid, "O5")
	many := Obj{}
	for i := range 49 {
		many["c"+itoa(i)] = 0
	}
	add("invalid", "counters-over-cap", "49 counters (at most 48)", sign(h1.with("counters", many), n1.host), reason.SizeExceeded, "O5")
	add("invalid", "unknown-flag", "a flag outside the enum", sign(h1.with("flags", set("rebooted")), n1.host), reason.FieldInvalid, "O5")
	add("invalid", "nonce-short", "reset_nonce of 15 bytes", sign(h1.with("reset_nonce", B64(sum("n")[:15])), n1.host),
		reason.FieldInvalid, "S6")
	add("invalid", "no-checkpoint", "the checkpoint member is missing", sign(h1.with("checkpoint", nil), n1.host), reason.FieldMissing, "O5")
	add("invalid", "root-short", "a checkpoint root of 31 bytes", sign(h1.with("checkpoint", Obj{"size": 3,
		"root": B64(sum("r")[:31])}), n1.host), reason.FieldInvalid, "O5")
	add("invalid", "seq-zero", "seq 0 (a serial starts at 1)", sign(h1.with("seq", 0), n1.host), reason.FieldInvalid, "O5")
	seq := func(slug, desc string, steps []Step, cases ...string) {
		g.add(&Vector{Object: "heartbeat", Class: "sequence", Slug: slug, Desc: desc, Context: "heartbeat-a", Cases: cases,
			Steps: steps})
	}
	first := sign(h1, n1.host)
	seq("grows", "seq 1 at size 3, then seq 2 at size 5 with its consistency proof", []Step{{Op: "verify", Input: first},
		{Op: "verify", Input: sign(base(2, 5), n1.host), Args: proof(3, 5)}}, "O5", "S5")
	seq("replay", "the same seq twice", []Step{{Op: "verify", Input: first},
		{Op: "verify", Input: sign(h1.with("time", tNow-1), n1.host), Reason: reason.HeartbeatReplay}}, "O5", "S5")
	seq("boot-count-down", "boot_count lower than last seen", []Step{{Op: "verify", Input: first},
		{Op: "verify", Input: sign(base(2, 3).with("boot_count", 2), n1.host), Reason: reason.StateRollback}}, "S5")
	seq("bundle-serial-down", "bundle_serial lower than last seen", []Step{{Op: "verify", Input: sign(h1.with("bundle_serial", 2), n1.host)},
		{Op: "verify", Input: sign(base(2, 3), n1.host), Reason: reason.StateRollback}}, "S5")
	seq("tpm-dropped", "tpm_counter present, then absent", []Step{{Op: "verify", Input: sign(h1.with("tpm_counter", 41), n1.host)},
		{Op: "verify", Input: sign(base(2, 3), n1.host), Reason: reason.StateRollback}}, "S5")
	seq("log-shrinks", "the checkpoint size goes from 5 to 3", []Step{{Op: "verify", Input: sign(base(1, 5), n1.host)},
		{Op: "verify", Input: sign(base(2, 3), n1.host), Reason: reason.StateRollback}}, "S5", "O5")
	seq("same-size-other-root", "the same size with another root", []Step{{Op: "verify", Input: first},
		{Op: "verify", Input: sign(base(2, 3).with("checkpoint", Obj{"size": 3, "root": root(4)}), n1.host),
			Reason: reason.CheckpointInconsistent}}, "O5")
	seq("forked-growth", "size 5 whose root the proof from size 3 does not reach", []Step{{Op: "verify", Input: first},
		{Op: "verify", Input: sign(base(2, 5).with("checkpoint", Obj{"size": 5, "root": root(6)}), n1.host), Args: proof(3, 5),
			Reason: reason.CheckpointInconsistent}}, "O5")
	seq("binding-before-consistency", "node-3's key on node-1's next heartbeat: binding is checked first", []Step{
		{Op: "verify", Input: first},
		{Op: "verify", Input: sign(base(2, 3).with("checkpoint", Obj{"size": 3, "root": root(4)}), n3.host),
			Reason: reason.SigKeyBinding}}, "O5")
	g.question("Heartbeat vectors judge the controller's order of section 8; `args.proof` (b64 hashes) is the " +
		"consistency proof from the last accepted checkpoint, which section 8 takes from the log sync without naming it.")
}
