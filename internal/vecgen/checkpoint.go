package vecgen

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Checkpoints (section 11). Notes are signed through golang.org/x/mod/sumdb/note, a second implementation of the
// C2SP signed-note format; cosignatures (cosignature/v1, type 0x04) go through its Signer interface.

func noteKeyID(name string, typ byte, pub []byte) []byte {
	h := sum(name + "\n" + string([]byte{typ}) + string(pub))
	return h[:4]
}

// logSigner is note's own Ed25519 signer, built from the test key's seed.
func logSigner(name string, k *Key) note.Signer {
	skey := "PRIVATE+KEY+" + name + "+" + hex.EncodeToString(noteKeyID(name, 0x01, k.Pub)) + "+" +
		base64.StdEncoding.EncodeToString(append([]byte{0x01}, k.Seed[:]...))
	s, err := note.NewSigner(skey)
	if err != nil {
		panic(err)
	}
	return s
}

// cosigner signs cosignature/v1 at a fixed time; id overrides the key id (for collision vectors).
type cosigner struct {
	name string
	k    *Key
	t    int64
	id   []byte
}

func (c cosigner) Name() string { return c.name }
func (c cosigner) KeyHash() uint32 {
	id := c.id
	if id == nil {
		id = noteKeyID(c.name, 0x04, c.k.Pub)
	}
	return binary.BigEndian.Uint32(id)
}
func (c cosigner) Sign(msg []byte) ([]byte, error) {
	m := append([]byte("cosignature/v1\ntime "+itoa(int(c.t))+"\n"), msg...)
	out := binary.BigEndian.AppendUint64(nil, uint64(c.t))
	return append(out, ed25519.Sign(c.k.Priv, m)...), nil
}

// otherLog signs as the log key's name and key id with another key (a key id collision, or a forged log line).
type otherLog struct {
	name string
	id   []byte
	k    *Key
}

func (o otherLog) Name() string                    { return o.name }
func (o otherLog) KeyHash() uint32                 { return binary.BigEndian.Uint32(o.id) }
func (o otherLog) Sign(msg []byte) ([]byte, error) { return ed25519.Sign(o.k.Priv, msg), nil }

func signNote(text string, signers ...note.Signer) []byte {
	b, err := note.Sign(&note.Note{Text: text}, signers...)
	if err != nil {
		panic(err)
	}
	return b
}

func (g *Gen) checkpointVectors() {
	f := g.fleetA
	ns := g.nodes(f)
	t1 := Enc(topology(f, ns, 1, "", tG1Issued+86400, tG1Issued+86400+365*86400))
	var w []*Key
	for i := 1; i <= 4; i++ {
		w = append(w, g.kr.Ed("witness-"+f.name+itoa(i), "witness"))
	}
	wname := func(k *Key) string { return k.Name + ".example" }
	ctx := func(name string, k int, ws ...*Key) {
		m := Enc(f.manifest(1, "", tG1Issued, tG1After))
		if len(ws) > 0 {
			keys := make([]string, len(ws))
			for i, x := range ws {
				keys[i] = VKey(wname(x), 0x04, x.Pub)
			}
			m = Enc(f.manifest(1, "", tG1Issued, tG1After).with("witnesses", Obj{"k": k, "keys": set(keys...)}))
		}
		g.context(name, Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(m),
			"manifests": []string{B64(m)}, "topologies": []string{B64(t1)}})
	}
	ctx("checkpoint-a", 1)
	ctx("checkpoint-a-k1-of-2", 1, w[0], w[1])
	ctx("checkpoint-a-k2-of-3", 2, w[0], w[1], w[2])
	ctx("checkpoint-a-k2-of-4", 2, w[0], w[1], w[2], w[3])
	w1 := f.witn[0] // the default manifest's single witness

	// A log of 7 leaves; heads at sizes 5 and 7, with the consistency proof between them (tlog).
	s := &hashStore{}
	for i := 0; i < 7; i++ {
		hs, err := tlog.StoredHashes(int64(i), []byte("checkpoint leaf "+itoa(i)), s)
		if err != nil {
			panic(err)
		}
		s.h = append(s.h, hs...)
	}
	head := func(size int) string {
		h, err := tlog.TreeHash(int64(size), s)
		if err != nil {
			panic(err)
		}
		return B64(h[:])
	}
	cons, err := tlog.ProveTree(7, 5, s)
	if err != nil {
		panic(err)
	}
	var consP []string
	for _, h := range cons {
		consP = append(consP, B64(h[:]))
	}
	n1 := f.origin + "/node-1"
	text := func(origin string, size int, root string) string {
		return origin + "\n" + itoa(size) + "\n" + root + "\n"
	}
	lsig := logSigner(n1, ns[0].log)
	co := func(k *Key, name string) cosigner { return cosigner{name: name, k: k, t: tNow - 60} }
	cw1 := co(w1, wname(w1))
	t5 := text(n1, 5, head(5))
	add := func(class, slug, desc, c string, in []byte, code string, warn []string, cases ...string) {
		g.add(&Vector{Object: "checkpoint", Class: class, Slug: slug, Desc: desc, Context: c, Input: in,
			Reason: code, Warnings: warn, Cases: cases})
	}
	warn := []string{reason.QuorumBelowMajority}

	add("valid", "k-cosignatures", "node-1 head of size 5, one cosignature, quorum 1 of 1", "checkpoint-a", signNote(t5, lsig, cw1), "", nil, "V1")
	ctlText := text(f.origin+"/ctl", 5, head(5))
	add("valid", "ctl-log", "the ctl log's head, against ctl_log_vkey", "checkpoint-a", signNote(ctlText, logSigner(f.origin+"/ctl", f.ctlLog), cw1), "", nil, "Q2")
	opnText := text(f.origin+"/opn", 2, head(2))
	add("valid", "opener-log", "an opener log's head, against the manifest opener's log_vkey", "checkpoint-a", signNote(opnText, logSigner(f.origin+"/opn", f.opnLog), cw1), "", nil, "Q4")
	add("invalid", "opener-log-signed-by-ctl-key", "an opener log's head signed by the ctl log key", "checkpoint-a", signNote(opnText, logSigner(f.origin+"/opn", f.ctlLog), cw1), reason.SigInvalid, nil, "Q4")
	bo, bk := g.bastionEntry(f)
	tb := Enc(topology(f, ns, 1, "", tG1Issued+86400, tG1Issued+86400+365*86400).with("bastions", []any{bo}))
	mb := Enc(f.manifest(1, "", tG1Issued, tG1After))
	g.context("checkpoint-a-bastion", Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(mb),
		"manifests": []string{B64(mb)}, "topologies": []string{B64(tb)}})
	bn := f.origin + "/bst-ovh"
	bText := text(bn, 5, head(5))
	add("valid", "bastion-log", "a bastion adapter's head, against the topology's bastion log_vkey (J13)", "checkpoint-a-bastion", signNote(bText, logSigner(bn, bk), cw1), "", nil, "V5")
	add("invalid", "bastion-log-signed-by-node-key", "a bastion adapter's head signed by node-1's log key", "checkpoint-a-bastion", signNote(bText, logSigner(bn, ns[0].log), cw1), reason.SigInvalid, nil, "V5")
	add("invalid", "bastion-log-not-in-topology", "a bastion head where the topology lists no bastions", "checkpoint-a", signNote(bText, logSigner(bn, bk), cw1), reason.CheckpointOrigin, nil, "V5")
	add("valid", "k1-of-2-warns", "quorum 1 of 2: accepted with the warning", "checkpoint-a-k1-of-2", signNote(t5, lsig, co(w[0], wname(w[0]))), "", warn, "H7")
	add("valid", "k2-of-4-warns", "quorum 2 of 4: accepted with the warning", "checkpoint-a-k2-of-4", signNote(t5, lsig, co(w[0], wname(w[0])), co(w[1], wname(w[1]))), "", warn, "H7")
	add("valid", "k2-of-3-no-warning", "quorum 2 of 3: a strict majority, no warning", "checkpoint-a-k2-of-3", signNote(t5, lsig, co(w[0], wname(w[0])), co(w[1], wname(w[1]))), "", nil, "H7")
	stranger := g.kr.Ed("witness-stranger", "witness")
	add("valid", "unknown-witness-line-ignored", "an extra cosignature by a key the manifest does not list", "checkpoint-a", signNote(t5, lsig, cw1, co(stranger, wname(stranger))), "", nil, "H5")
	add("invalid", "duplicate-witness-counted-once", "two cosignatures by one witness where k is 2 (reading 44)", "checkpoint-a-k2-of-3",
		append(signNote(t5, lsig, co(w[0], wname(w[0]))), []byte(strings.SplitAfter(string(signNote(t5, cosigner{name: wname(w[0]), k: w[0], t: tNow - 30})), "\n\n")[1])...), reason.SigThreshold, nil, "H5")
	add("invalid", "k-minus-1", "one cosignature where the quorum is 2 of 3", "checkpoint-a-k2-of-3", signNote(t5, lsig, co(w[0], wname(w[0]))), reason.SigThreshold, nil, "H5")
	add("invalid", "no-cosignature", "the log's signature alone", "checkpoint-a", signNote(t5, lsig), reason.SigThreshold, nil, "H5")

	// Origin (W2 for notes).
	for _, o := range []struct{ slug, desc, origin string }{
		{"origin-placeholder", "origin under the EXTDOM placeholder", "EXTDOM/jumpcheck/" + f.id + "/node-1"},
		{"origin-other-domain", "origin under another domain than log_origin", "logs.other.example/jumpcheck/" + f.id + "/node-1"},
		{"origin-other-log", "origin naming a log the topology lacks", f.origin + "/node-9"},
		{"origin-other-fleet", "a head of fleet b's node-1", g.fleetB.origin + "/node-1"},
	} {
		add("invalid", o.slug, o.desc, "checkpoint-a", signNote(text(o.origin, 5, head(5)), logSigner(o.origin, ns[0].log), cw1), reason.CheckpointOrigin, nil, "W2")
	}

	// Format.
	good := string(signNote(t5, lsig, cw1))
	add("invalid", "size-leading-zero", "tree size written 05", "checkpoint-a", signNote(text(n1, 5, head(5))[:len(n1)+1]+"05\n"+head(5)+"\n", lsig, cw1), reason.CheckpointFormat, nil, "V1")
	add("invalid", "extension-line", "a fourth line in the note text", "checkpoint-a", signNote(t5+"extra\n", lsig, cw1), reason.CheckpointFormat, nil, "V1")
	add("invalid", "crlf", "CRLF line ends", "checkpoint-a", []byte(strings.ReplaceAll(good, "\n", "\r\n")), reason.CheckpointFormat, nil, "V1")
	add("invalid", "no-final-newline", "the last signature line without its newline", "checkpoint-a", []byte(strings.TrimSuffix(good, "\n")), reason.CheckpointFormat, nil, "V1")
	add("invalid", "root-not-32-bytes", "a root hash of 31 bytes", "checkpoint-a", signNote(text(n1, 5, B64(make([]byte, 31))), lsig, cw1), reason.CheckpointFormat, nil, "V1")

	// Signatures and time.
	add("invalid", "key-id-collision", "a line under the log key's name and key id, signed by another key", "checkpoint-a",
		signNote(t5, otherLog{n1, noteKeyID(n1, 0x01, ns[0].log.Pub), ns[1].log}, cw1), reason.SigInvalid, nil, "V1")
	add("invalid", "no-log-signature", "cosigned, but no line by the log key", "checkpoint-a", signNote(t5, cw1), reason.SigInvalid, nil, "V1")
	future := cosigner{name: wname(w1), k: w1, t: tNow + skew + 1}
	add("invalid", "cosignature-in-future", "the only cosignature is dated skew_s + 1 ahead", "checkpoint-a", signNote(t5, lsig, future), reason.NotYetValid, nil, "V1")

	// Sequences: the last cosigned head per log (O3, V3, H7).
	t7 := text(n1, 7, head(7))
	fork := text(n1, 5, B64(sum("another tree")))
	seq := func(slug, desc, c string, cases []string, steps ...Step) {
		g.add(&Vector{Object: "checkpoint", Class: "sequence", Slug: slug, Desc: desc, Context: c, Steps: steps, Cases: cases})
	}
	seq("grow-with-proof", "size 5, then size 7 with the consistency proof", "checkpoint-a", []string{"L1"},
		Step{Op: "verify", Input: signNote(t5, lsig, cw1)}, Step{Op: "verify", Input: signNote(t7, lsig, cw1), Args: Obj{"proof": consP}})
	seq("grow-without-proof", "size 5, then size 7 without a consistency proof", "checkpoint-a", []string{"O3"},
		Step{Op: "verify", Input: signNote(t5, lsig, cw1)}, Step{Op: "verify", Input: signNote(t7, lsig, cw1), Reason: reason.CheckpointInconsistent})
	seq("smaller-after-larger", "size 7, then size 5: truncation", "checkpoint-a", []string{"O3"},
		Step{Op: "verify", Input: signNote(t7, lsig, cw1)}, Step{Op: "verify", Input: signNote(t5, lsig, cw1), Reason: reason.CheckpointInconsistent})
	seq("fork-equal-size", "two heads of size 5 with different roots", "checkpoint-a", []string{"V3"},
		Step{Op: "verify", Input: signNote(t5, lsig, cw1)}, Step{Op: "verify", Input: signNote(fork, lsig, cw1), Reason: reason.CheckpointInconsistent})
	seq("split-view-k1-of-2", "two heads of size 5, each cosigned by another witness: the second is refused", "checkpoint-a-k1-of-2", []string{"H7"},
		Step{Op: "verify", Input: signNote(t5, lsig, co(w[0], wname(w[0]))), Warnings: warn},
		Step{Op: "verify", Input: signNote(fork, lsig, co(w[1], wname(w[1]))), Reason: reason.CheckpointInconsistent})
	seq("same-head-twice", "the same head of size 5 twice", "checkpoint-a", []string{"L1"},
		Step{Op: "verify", Input: signNote(t5, lsig, cw1)}, Step{Op: "verify", Input: signNote(t5, lsig, cw1)})

	// ML-DSA-44 witnesses (J8): type 0x06 vkeys, cosignatures over the C2SP CosignedSubtree.
	m1 := mldsaKey("witness-" + f.name + "-pq1")
	m1name := "witness-" + f.name + "-pq1.example"
	m1vkey := VKey(m1name, 0x06, m1.PublicKey().Bytes())
	mctx := func(name string, k int, keys ...string) {
		m := Enc(f.manifest(1, "", tG1Issued, tG1After).with("witnesses", Obj{"k": k, "keys": set(keys...)}))
		g.context(name, Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(m),
			"manifests": []string{B64(m)}, "topologies": []string{B64(t1)}})
	}
	mctx("checkpoint-a-mldsa", 1, m1vkey)
	mctx("checkpoint-a-mixed-k2-of-3", 2, VKey(wname(w[0]), 0x04, w[0].Pub), VKey(wname(w[1]), 0x04, w[1].Pub), m1vkey)
	mc := func(mode string) mldsaCosigner {
		return mldsaCosigner{name: m1name, sk: m1, t: tNow - 60, mode: mode}
	}
	add("valid", "mldsa-cosignature", "one ML-DSA-44 cosignature, quorum 1 of 1", "checkpoint-a-mldsa", signNote(t5, lsig, mc("")), "", nil, "V1", "H5")
	add("valid", "mixed-ed25519-and-mldsa", "quorum 2 of 3 reached by one Ed25519 and one ML-DSA-44 witness", "checkpoint-a-mixed-k2-of-3",
		signNote(t5, lsig, co(w[0], wname(w[0])), mc("")), "", nil, "H5")
	add("invalid", "mldsa-other-tree-size", "the ML-DSA-44 cosignature covers end = size + 1", "checkpoint-a-mldsa", signNote(t5, lsig, mc("end+1")), reason.SigThreshold, nil, "V1")
	add("invalid", "mldsa-other-cosigner-name", "the signed structure names another cosigner than the line", "checkpoint-a-mldsa", signNote(t5, lsig, mc("name")), reason.SigThreshold, nil, "V1")
	add("invalid", "mldsa-over-ed25519-message", "ML-DSA-44 over the Ed25519 cosignature/v1 message", "checkpoint-a-mldsa", signNote(t5, lsig, mc("v1")), reason.SigThreshold, nil, "V1")
	add("invalid", "mldsa-signature-truncated", "the ML-DSA-44 signature one byte short", "checkpoint-a-mldsa", signNote(t5, lsig, mc("short")), reason.SigThreshold, nil, "V1")
	add("invalid", "mldsa-key-as-ed25519-id", "an ML-DSA-44 line under the key id computed with type 0x04", "checkpoint-a-mldsa", signNote(t5, lsig, mc("id04")), reason.SigThreshold, nil, "V1")

	g.gap("checkpoint", "RFC 3161 timestamp beside the daily checkpoint (format only, not verified in v1)",
		"crosscheck/ over these vectors with the note package's own verifier (release gate)")
}

// mldsaKey is a deterministic ML-DSA-44 test key from a label (FIPS 204 seed form).
func mldsaKey(label string) *mldsa.PrivateKey {
	seed := sum("jumpcheck vecgen mldsa " + label)
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed[:])
	if err != nil {
		panic(err)
	}
	return k
}

// mldsaCosigner signs a C2SP ML-DSA-44 checkpoint cosignature (tlog-cosignature, type 0x06), written here from the
// C2SP text and not from the verifier. mode breaks one thing: end+1, name, v1, short, id04.
type mldsaCosigner struct {
	name string
	sk   *mldsa.PrivateKey
	t    int64
	mode string
}

func (c mldsaCosigner) Name() string { return c.name }
func (c mldsaCosigner) KeyHash() uint32 {
	typ := byte(0x06)
	if c.mode == "id04" {
		typ = 0x04
	}
	return binary.BigEndian.Uint32(noteKeyID(c.name, typ, c.sk.PublicKey().Bytes()))
}
func (c mldsaCosigner) Sign(text []byte) ([]byte, error) {
	l := strings.Split(string(text), "\n")
	size, _ := strconv.ParseUint(l[1], 10, 64)
	root, _ := base64.StdEncoding.DecodeString(l[2])
	name := c.name
	if c.mode == "name" {
		name = "witness-other.example"
	}
	if c.mode == "end+1" {
		size++
	}
	var msg []byte
	if c.mode == "v1" {
		msg = append([]byte("cosignature/v1\ntime "+itoa(int(c.t))+"\n"), text...)
	} else {
		msg = []byte("subtree/v1\n")
		msg = append(msg, 0, byte(len(name)))
		msg = append(msg, name...)
		msg = binary.BigEndian.AppendUint64(msg, uint64(c.t))
		msg = append(msg, byte(len(l[0])))
		msg = append(msg, l[0]...)
		msg = binary.BigEndian.AppendUint64(msg, 0)
		msg = binary.BigEndian.AppendUint64(msg, size)
		msg = append(msg, root...)
	}
	sig, err := c.sk.SignDeterministic(msg, &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	if c.mode == "short" {
		sig = sig[:len(sig)-1]
	}
	return append(binary.BigEndian.AppendUint64(nil, uint64(c.t)), sig...), nil
}
