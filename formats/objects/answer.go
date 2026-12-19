package objects

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/binary"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Sealed answer (section 10.6): the answer statement and the answer of a read above T0, sealed to the per-read
// answer key the reader put in its receipt, so whoever relays it (the controller) cannot read it.
const (
	answerPadMin = 1024     // smallest padded size
	AnswerMax    = 16 << 20 // largest answer before padding

	// ReadRangeMax is the most log indices one read spans (to_idx - from_idx + 1): the controller refuses a wider
	// query when it is offered, the opener before it logs an opening (SPEC-opener.md section 4, step 4).
	ReadRangeMax = 1 << 16

	NSAnswer      = "jumpcheck-answer-v1"
	AnswerStmtCap = 1024 // answer statement payload (section 1.6)
	AnswerEnvCap  = 2048 // answer statement envelope
)

// AnswerInfo is the HPKE info string of a sealed answer.
func AnswerInfo(fleet, requestID string) string {
	return "jumpcheck-answer-v1:" + fleet + ":" + requestID
}

// frameAnswer frames the statement envelope and the answer, each after a 4-byte big-endian length, then zeros up to
// the next power of two of at least answerPadMin, so the sealed size shows only the bucket, not the row count.
func frameAnswer(statement, answer []byte) []byte {
	n := answerPadMin
	for n < 8+len(statement)+len(answer) {
		n *= 2
	}
	out := make([]byte, n)
	binary.BigEndian.PutUint32(out, uint32(len(statement)))
	copy(out[4:], statement)
	binary.BigEndian.PutUint32(out[4+len(statement):], uint32(len(answer)))
	copy(out[8+len(statement):], answer)
	return out
}

// SealAnswer frames the statement (empty for a ctl-only read) and the answer and seals them (RFC 9180 base mode,
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, empty AAD) to answerKey, the 32-byte X25519 public key from
// the receipt. It returns enc || ct.
func SealAnswer(answerKey []byte, fleet, requestID string, statement, answer []byte) ([]byte, error) {
	if len(answer) > AnswerMax || len(statement) > AnswerEnvCap {
		return nil, reason.New(reason.SizeExceeded)
	}
	pk, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(answerKey)
	if err != nil {
		return nil, reason.New(reason.FieldInvalid)
	}
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(AnswerInfo(fleet, requestID)),
		frameAnswer(statement, answer))
}

// OpenAnswer is the reader's side: it opens a sealed answer with the per-read private key and returns the statement
// envelope (empty for a ctl-only read) and the answer. Anything other than exact framing with zero padding is
// answer_invalid.
func OpenAnswer(priv hpke.PrivateKey, fleet, requestID string, sealed []byte) (statement, answer []byte, err error) {
	bad := reason.New(reason.AnswerInvalid)
	pt, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(AnswerInfo(fleet, requestID)), sealed)
	if err != nil || len(pt) < 8 {
		return nil, nil, bad
	}
	ns := int(binary.BigEndian.Uint32(pt))
	if ns > AnswerEnvCap || 8+ns > len(pt) {
		return nil, nil, bad
	}
	na := int(binary.BigEndian.Uint32(pt[4+ns:]))
	if na > AnswerMax || 8+ns+na > len(pt) {
		return nil, nil, bad
	}
	statement, answer = pt[4:4+ns], pt[8+ns:8+ns+na]
	if len(pt) != len(frameAnswer(statement, answer)) {
		return nil, nil, bad
	}
	for _, b := range pt[8+ns+na:] {
		if b != 0 {
			return nil, nil, bad
		}
	}
	return statement, answer, nil
}

func answerSchema() schema {
	return schema{
		{"request_id", true, strV(jcss.DefaultStr, reTicketID.MatchString)},
		{"receipt", true, digestV()},
		{"log", true, strV(jcss.DefaultStr, OpenerID)},
		{"opening", true, uintIn(0, jcss.MaxInt)},
		{"answer_idx", true, uintIn(0, jcss.MaxInt)},
		{"answer", true, digestV()},
		{"size", true, uintIn(0, AnswerMax)},
		{"time", true, timeV()},
	}
}

// AnswerRead is what the reader knows of its own read: the receipt it signed and the logs it asked for.
type AnswerRead struct {
	Fleet     string
	RequestID string
	Receipt   []byte // the receipt envelope bytes
	CtlOnly   bool   // the read's logs are ctl alone: answered by the controller, no statement
}

// AnswerStatement is a verified answer statement.
type AnswerStatement struct {
	Payload []byte
	V       *jcss.Value
}

// VerifyAnswer checks an opened answer against the manifest's openers and the reader's own read (section 10.6), in
// the order of the section's refusal list.
func VerifyAnswer(m *Manifest, now, skew int64, rd AnswerRead, statement, answer []byte) (*AnswerStatement, error) {
	if len(statement) == 0 {
		if rd.CtlOnly {
			return nil, nil
		}
		return nil, reason.New(reason.AnswerInvalid)
	}
	env, err := envelope.Parse(statement, AnswerEnvCap)
	if err != nil {
		return nil, err
	}
	if len(env.Entries) != 1 {
		return nil, reason.New(reason.SizeExceeded)
	}
	var keys []ssh.PublicKey
	for _, o := range m.Openers() {
		if o.Key != nil {
			keys = append(keys, o.Key.Pub)
		}
	}
	cls, err := envelope.Classify(env, NSAnswer, keys, sshsig.Options{})
	if err != nil {
		return nil, err
	}
	v, err := payloadSteps(env.Payload, NSAnswer, AnswerStmtCap, answerSchema())
	if err != nil {
		return nil, err
	}
	if str(v, "fleet") != rd.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	if num(v, "time") > now+skew {
		return nil, reason.New(reason.NotYetValid)
	}
	raw, _ := sshsig.RawKey(cls.Keys[0])
	if o := m.Opener(str(v, "log")); o == nil || o.Key == nil || !bytes.Equal(o.Key.Raw, raw) {
		return nil, reason.New(reason.SigKeyBinding)
	}
	if str(v, "request_id") != rd.RequestID || str(v, "receipt") != Digest(rd.Receipt) {
		return nil, reason.New(reason.ReceiptMismatch)
	}
	if str(v, "answer") != Digest(answer) || num(v, "size") != int64(len(answer)) {
		return nil, reason.New(reason.AnswerMismatch)
	}
	return &AnswerStatement{Payload: env.Payload, V: v}, nil
}
