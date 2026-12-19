package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// vecDir is the vector directory of the run, for verifiers that need the test key registry.
var vecDir string

// openAnswer runs op open_answer (section 10.6): args.answer_key names the reader's X25519 test key, args.receipt is
// the receipt envelope the reader signed; the request id and the logs come from its payload.
func openAnswer(st *objects.FleetState, in []byte, args *jcss.Value) error {
	get := func(n string) *jcss.Value { x, _ := args.Get(n); return x }
	seed := sha256.Sum256([]byte(loadKeys(vecDir)[get("answer_key").Str].derivation))
	priv, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(seed[:])
	if err != nil {
		fail(fmt.Errorf("answer key: %v", err))
	}
	rcpt, _ := base64.StdEncoding.DecodeString(get("receipt").Str)
	env, err := envelope.Parse(rcpt, objects.ReceiptEnvCap)
	if err != nil {
		fail(fmt.Errorf("answer: receipt: %v", err))
	}
	p, err := jcss.Parse(env.Payload, jcss.Options{MaxBytes: objects.ReceiptCap})
	if err != nil {
		fail(fmt.Errorf("answer: receipt payload: %v", err))
	}
	id, _ := p.Get("request_id")
	logs, _ := p.Get("logs")
	man, err := st.Stored()
	if err != nil || man == nil {
		fail(fmt.Errorf("answer: context manifest: %v", err))
	}
	stmt, answer, err := objects.OpenAnswer(priv, st.Fleet, id.Str, in)
	if err != nil {
		return err
	}
	rd := objects.AnswerRead{Fleet: st.Fleet, RequestID: id.Str, Receipt: rcpt,
		CtlOnly: len(logs.Arr) == 1 && logs.Arr[0].Str == "ctl"}
	_, err = objects.VerifyAnswer(man, st.Now, st.Skew, rd, stmt, answer)
	return err
}

func init() {
	verifiers["answer"] = func(st *objects.FleetState, op string, in []byte, args *jcss.Value) ([]string, func(), error) {
		if op != "open_answer" {
			return nil, nil, errNotYet
		}
		return nil, nil, openAnswer(st, in, args)
	}
}

// loadOpenerRequest runs op load of an opener request: args.body, args.aud and args.seen (nonces already seen).
func loadOpenerRequest(st *objects.FleetState, in []byte, args *jcss.Value) error {
	get := func(n string) *jcss.Value { x, _ := args.Get(n); return x }
	body, _ := base64.StdEncoding.DecodeString(get("body").Str)
	seen := map[string]bool{}
	for _, s := range get("seen").Arr {
		seen[s.Str] = true
	}
	man, err := st.Stored()
	if err != nil || man == nil {
		fail(fmt.Errorf("opener: context manifest: %v", err))
	}
	rs := &objects.OpenerRequestState{Fleet: st.Fleet, Manifest: man, Aud: get("aud").Str, Now: st.Now, Skew: st.Skew,
		Seen: func(n string) bool { return seen[n] }}
	_, err = objects.VerifyOpenerRequest(rs, in, body)
	return err
}

func init() {
	verifiers["opener"] = func(st *objects.FleetState, op string, in []byte, args *jcss.Value) ([]string, func(), error) {
		if op != "load" {
			return nil, nil, errNotYet
		}
		return nil, nil, loadOpenerRequest(st, in, args)
	}
}
