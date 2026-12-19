package objects

import (
	"bytes"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Opener request (section 10.8): the signed header of every call an opener makes to the controller
// (SPEC-opener.md section 2).
const (
	NSOpenerRequest     = "jumpcheck-opener-request-v1"
	OpenerRequestCap    = 1024
	OpenerRequestEnvCap = 2048
	OpenerRequestMaxAge = 300
)

// OpenerOps are the operations of SPEC-opener.md section 3.
var OpenerOps = []string{"manifests", "topologies", "log", "key_file", "claim", "result", "append", "checkpoint", "export_files", "checkpoint_of"}

func openerRequestSchema() schema {
	return schema{
		{"opener", true, strV(jcss.DefaultStr, OpenerID)},
		{"op", true, enumV(OpenerOps...)},
		{"aud", true, strV(261, nil)},
		{"time", true, timeV()},
		{"nonce", true, b64V(16, 16)},
		{"body", true, digestV()},
	}
}

// OpenerRequest is a verified opener request.
type OpenerRequest struct {
	Payload []byte
	V       *jcss.Value
	Opener  string
	Op      string
	Nonce   string
	Time    int64
}

// OpenerRequestState is what the controller checks a request against: the manifest in force, its own origin and
// clock, and the nonces it saw in the last OpenerRequestMaxAge + Skew seconds.
type OpenerRequestState struct {
	Fleet    string
	Manifest *Manifest
	Aud      string // the controller's origin, as the opener addresses it
	Now      int64
	Skew     int64
	Seen     func(nonce string) bool
}

// VerifyOpenerRequest checks an opener request envelope and the body it covers, in the order of section 10.8.
func VerifyOpenerRequest(st *OpenerRequestState, blob, body []byte) (*OpenerRequest, error) {
	env, err := envelope.Parse(blob, OpenerRequestEnvCap)
	if err != nil {
		return nil, err
	}
	if len(env.Entries) != 1 {
		return nil, reason.New(reason.SizeExceeded)
	}
	var keys []ssh.PublicKey
	for _, o := range st.Manifest.Openers() {
		if o.Key != nil {
			keys = append(keys, o.Key.Pub)
		}
	}
	cls, err := envelope.Classify(env, NSOpenerRequest, keys, sshsig.Options{})
	if err != nil {
		return nil, err
	}
	v, err := payloadSteps(env.Payload, NSOpenerRequest, OpenerRequestCap, openerRequestSchema())
	if err != nil {
		return nil, err
	}
	if str(v, "fleet") != st.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	t := num(v, "time")
	if t > st.Now+st.Skew {
		return nil, reason.New(reason.NotYetValid)
	}
	if st.Now >= t+OpenerRequestMaxAge+st.Skew {
		return nil, reason.New(reason.Expired)
	}
	raw, _ := sshsig.RawKey(cls.Keys[0])
	id := str(v, "opener")
	if o := st.Manifest.Opener(id); o == nil || o.Key == nil || !bytes.Equal(o.Key.Raw, raw) {
		return nil, reason.New(reason.SigKeyBinding)
	}
	if str(v, "aud") != st.Aud || str(v, "body") != Digest(body) {
		return nil, reason.New(reason.RequestMismatch)
	}
	// The nonce is recorded last, so a copy with another body cannot spend the real request's nonce.
	nonce := str(v, "nonce")
	if st.Seen != nil && st.Seen(nonce) {
		return nil, reason.New(reason.RequestReplay)
	}
	return &OpenerRequest{Payload: env.Payload, V: v, Opener: id, Op: str(v, "op"), Nonce: nonce, Time: t}, nil
}
