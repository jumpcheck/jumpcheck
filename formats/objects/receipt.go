package objects

import (
	"encoding/binary"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Read receipt constants (section 10.6).
const (
	NSReceipt     = "jumpcheck-read-receipt-v1"
	ReceiptCap    = 4096
	ReceiptEnvCap = 8192
	ReceiptMaxAge = 300
)

// Offer is what the controller holds for one read between the request id and the receipt: the request id it issued
// and the reader's request. Nothing has been opened yet (receipt first, ADR-0019 OP0). ToIdx < 0 means absent (a
// standing config receipt).
type Offer struct {
	RequestID, Reader, Tier, Surface, Query, ExportID string
	Logs                                              []string
	FromIdx, ToIdx                                    int64
	Reason                                            []byte
}

// ReceiptState is the controller's view at a read: the reader holders in force, its open offers and the request
// ids already receipted in the ctl log.
type ReceiptState struct {
	Fleet    string
	Now      int64
	Skew     int64
	Readers  []*Holder
	Offers   map[string]*Offer
	Receipts map[string]bool
}

// Receipt is a verified read receipt.
type Receipt struct {
	Payload []byte
	V       *jcss.Value
	Offer   *Offer
}

func receiptSchema() schema {
	return schema{
		{"request_id", true, strV(jcss.DefaultStr, reTicketID.MatchString)},
		{"reader", true, strV(jcss.DefaultStr, rePrinc.MatchString)},
		{"tier", true, enumV("t1", "t2")},
		{"surface", true, enumV("api", "export", "report", "mcp", "config")},
		{"query", true, digestV()}, {"answer_key", false, b64V(32, 32)}, {"export_id", false, idV()},
		{"logs", true, setV(1, 64, sealedLogV)},
		{"from_idx", true, uintIn(0, jcss.MaxInt)}, {"to_idx", false, uintIn(0, jcss.MaxInt)},
		{"reason", false, b64V(256, 0)}, {"nonce", true, b64V(16, 16)}, {"time", true, timeV()},
	}
}

// AnswerKey is the receipt's per-read X25519 public key, nil for a config receipt.
func (r *Receipt) AnswerKey() []byte { return b64(r.V, "answer_key") }

// sigKey reads the public key out of a binary SSHSIG blob (magic, version, then the key), nil when malformed.
func sigKey(blob []byte) ssh.PublicKey {
	if len(blob) < 14 || string(blob[:6]) != "SSHSIG" {
		return nil
	}
	n := binary.BigEndian.Uint32(blob[10:14])
	if uint64(len(blob)) < 14+uint64(n) {
		return nil
	}
	k, err := ssh.ParsePublicKey(blob[14 : 14+n])
	if err != nil {
		return nil
	}
	return k
}

// readerFor returns the reader holder in force that registers key k, or nil.
func (st *ReceiptState) readerFor(k ssh.PublicKey) *Holder {
	fp := Fingerprint(k.Marshal())
	for _, h := range st.Readers {
		if h.Kind == "reader" && h.KeyFP == fp && h.Fleet == st.Fleet &&
			st.Now+st.Skew >= h.Enrolled && st.Now < h.NotAfter+st.Skew {
			return h
		}
	}
	return nil
}

// VerifyReceipt runs the controller's checks of section 10.6 in the order of section 1.4. It changes no state.
func VerifyReceipt(st *ReceiptState, blob []byte) (*Receipt, error) {
	if len(blob) > ReceiptEnvCap {
		return nil, reason.New(reason.SizeExceeded)
	}
	env, err := envelope.Parse(blob, ReceiptCap)
	if err != nil {
		return nil, err
	}
	if len(env.Entries) != 1 {
		return nil, reason.New(reason.SizeExceeded)
	}
	// Step 3: the union key set is every key a reader holder in force registers.
	var keys []ssh.PublicKey
	if e := env.Entries[0]; e.T == envelope.TypeSSHSig {
		if k := sigKey(e.Sig); k != nil && st.readerFor(k) != nil {
			keys = append(keys, k)
		}
	}
	cls, err := envelope.Classify(env, NSReceipt, keys, sshsig.Options{})
	if err != nil {
		return nil, err
	}
	signer := cls.Keys[0]
	if signer.Type() == sshsig.KeySKEd25519 {
		if app := skApplication(signer.Marshal()); len(app) < 4 || app[:4] != "ssh:" {
			return nil, reason.New(reason.SigAlgorithm)
		}
	}
	v, err := payloadSteps(env.Payload, NSReceipt, ReceiptCap, receiptSchema())
	if err != nil {
		return nil, err
	}
	// Step 7, cross-member rules.
	surface := str(v, "surface")
	_, hasKey := v.Get("answer_key")
	_, hasExport := v.Get("export_id")
	_, hasTo := v.Get("to_idx")
	_, hasReason := v.Get("reason")
	switch {
	case str(v, "tier") == "t2" && !hasReason:
		return nil, reason.New(reason.ReadReasonMissing)
	case surface != "config" && (!hasKey || !hasTo):
		return nil, reason.New(reason.FieldMissing)
	case (surface == "export" || surface == "config") && !hasExport:
		return nil, reason.New(reason.FieldMissing)
	}
	// Step 8.
	if str(v, "fleet") != st.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	// Step 9: a receipt is good for 300 seconds.
	t := num(v, "time")
	if t > st.Now+st.Skew {
		return nil, reason.New(reason.NotYetValid)
	}
	if st.Now >= t+ReceiptMaxAge+st.Skew {
		return nil, reason.New(reason.Expired)
	}
	// Step 10: a request id this controller issued, not yet receipted.
	id := str(v, "request_id")
	off := st.Offers[id]
	if off == nil || st.Receipts[id] {
		return nil, reason.New(reason.ReceiptReplay)
	}
	// Step 11: the signer binding, then the request and the offer.
	if h := st.readerFor(signer); h == nil || h.Principal != str(v, "reader") {
		return nil, reason.New(reason.SigKeyBinding)
	}
	gotReason := b64(v, "reason")
	to := int64(-1)
	if hasTo {
		to = num(v, "to_idx")
	}
	logsV, _ := v.Get("logs")
	same := off.Reader == str(v, "reader") && off.Tier == str(v, "tier") && off.Surface == surface &&
		off.Query == str(v, "query") && off.ExportID == str(v, "export_id") &&
		len(off.Logs) == len(logsV.Arr) && off.FromIdx == num(v, "from_idx") && off.ToIdx == to &&
		string(off.Reason) == string(gotReason)
	for i := range logsV.Arr {
		same = same && i < len(off.Logs) && off.Logs[i] == logsV.Arr[i].Str
	}
	if !same {
		return nil, reason.New(reason.ReceiptMismatch)
	}
	return &Receipt{Payload: env.Payload, V: v, Offer: off}, nil
}
