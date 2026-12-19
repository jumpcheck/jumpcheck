package objects

import (
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// LoggedRead is one stored ctl leaf a reader was handed for its read (section 10.6, order step 4): the leaf, its
// leaf key, and its inclusion path under the checkpoint the reader holds.
type LoggedRead struct {
	Leaf, Key []byte
	Index     uint64
	Path      []merkle.Hash
}

// CheckHeld is the core of check_receipts (Q16): the held receipt must verify as the reader's own statement (signer
// a reader holder in force at the receipt's time, bound to its reader); then it is in the log when inLog says so.
// Not in the log and older than the manifest's checkpoint_interval_s plus skew is receipt_unlogged; younger is
// accepted (a checkpoint may not cover it yet).
func CheckHeld(st *FleetState, readers []*Holder, held []byte, inLog func([]byte) bool) error {
	_, _, err := CheckHeldState(st, readers, held, inLog)
	return err
}

// The states of an accepted held receipt (section 17.6).
const (
	ReceiptLogged  = "logged"  // a verified evidence_read leaf carries exactly its bytes
	ReceiptPending = "pending" // not in the log yet, and young enough that a checkpoint may not cover it
)

// CheckHeldState is CheckHeld with the state of an accepted receipt; for ReceiptPending also the time from which the
// receipt, still not logged, is receipt_unlogged.
func CheckHeldState(st *FleetState, readers []*Holder, held []byte, inLog func([]byte) bool) (string, int64, error) {
	env, err := envelope.Parse(held, ReceiptCap)
	if err != nil {
		return "", 0, err
	}
	pv, err := jcss.Parse(env.Payload, jcss.Options{MaxBytes: ReceiptCap})
	if err != nil {
		return "", 0, err
	}
	// The receipt is checked as the controller would have at its own time, against itself as the offer: this proves
	// it is the reader's signature, not that the controller offered it.
	off := &Offer{RequestID: str(pv, "request_id"), Reader: str(pv, "reader"), Tier: str(pv, "tier"),
		Surface: str(pv, "surface"), Query: str(pv, "query"), ExportID: str(pv, "export_id"),
		FromIdx: num(pv, "from_idx"), ToIdx: -1, Reason: b64(pv, "reason")}
	if _, ok := pv.Get("to_idx"); ok {
		off.ToIdx = num(pv, "to_idx")
	}
	if l, ok := pv.Get("logs"); ok {
		for _, x := range l.Arr {
			off.Logs = append(off.Logs, x.Str)
		}
	}
	t := num(pv, "time")
	rs := &ReceiptState{Fleet: st.Fleet, Now: t, Skew: st.Skew, Readers: readers,
		Offers: map[string]*Offer{off.RequestID: off}, Receipts: map[string]bool{}}
	if _, err := VerifyReceipt(rs, held); err != nil {
		return "", 0, err
	}
	if inLog(held) {
		return ReceiptLogged, 0, nil
	}
	man, err := st.Stored()
	if err != nil || man == nil {
		return "", 0, reason.New(reason.ManifestChain)
	}
	until := t + num(man.V, "checkpoint_interval_s") + st.Skew
	if st.Now >= until {
		return "", 0, reason.New(reason.ReceiptUnlogged)
	}
	return ReceiptPending, until, nil
}

// CheckReceipt is check_receipts with proofs: the ctl checkpoint the reader holds, and the leaves (with keys and
// inclusion paths) it was given. A leaf whose proof fails refuses the check; a leaf that opens to an evidence_read
// carrying exactly the held bytes puts the receipt in the log.
func CheckReceipt(st *FleetState, readers []*Holder, note []byte, held []byte, logged []LoggedRead) error {
	cp, _, err := VerifyCheckpoint(st, Heads{}, note, nil)
	if err != nil {
		return err
	}
	if cp.Log != "ctl" {
		return reason.New(reason.CheckpointOrigin)
	}
	carried := map[string]bool{}
	for _, l := range logged {
		p := LeafProof{Index: l.Index, Size: cp.Size, Path: l.Path, Root: cp.Root, LeafHash: merkle.LeafHash(l.Leaf)}
		if err := VerifyLeafProof(l.Leaf, p); err != nil {
			return err
		}
		if r, err := OpenLeaf(st.Fleet, l.Leaf, l.Key); err == nil && r.Kind == "evidence_read" {
			carried[string(b64(r.V, "receipt"))] = true
		}
	}
	return CheckHeld(st, readers, held, func(b []byte) bool { return carried[string(b)] })
}

// OpenLeaf opens one stored ctl or node leaf with its disclosed leaf key, without the log around it (no index or
// epoch continuity, no evidence checks that need state). A leaf that does not open is leaf_invalid.
func OpenLeaf(fleet string, stored, key []byte) (*Record, error) {
	v, err := payloadSteps(stored, TypLeaf, LeafCap, leafSchema())
	if err != nil {
		return nil, asLeaf(err)
	}
	if str(v, "fleet") != fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	if _, ok := v.Get("ct"); !ok {
		return nil, reason.New(reason.LeafInvalid)
	}
	st := &LeafState{Fleet: fleet, alone: true}
	return st.open(stored, v, key, str(v, "log"), num(v, "idx"))
}
