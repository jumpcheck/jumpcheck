// Package envelope parses the in-transit signature envelope of SPEC-formats.md section 1.2 and classifies its
// signature entries (step 3 of the verification order, section 1.4). The envelope is unsigned, so it is part of the
// pre-signature surface: its schema is fixed and checked strictly at step 2.
package envelope

import (
	"bytes"
	"encoding/base64"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Entry types (sig.t).
const (
	TypeSSHSig   = "sshsig"
	TypeKeyClerk = "keyclerk"
	TypeWebAuthn = "webauthn"
)

const (
	maxEntries = 16
	maxSigBlob = 512  // sig.sig, section 1.2
	maxProof   = 2048 // sig.proof, section 6.4
	entryFixed = 4096 // generous per-entry allowance for the outer cap
	outerFixed = 256
)

// Entry is one signature entry.
type Entry struct {
	T     string
	Sig   []byte // sshsig: the binary SSHSIG blob; webauthn: r || s
	Proof []byte // keyclerk
	// webauthn (SPEC-formats 12.1): the credential key blob, the authenticator data and the client data JSON, raw.
	Key, AuthData, CDJ []byte
}

// Envelope is a parsed envelope.
type Envelope struct {
	Payload []byte
	Entries []Entry
}

// OuterCap is the step-1 cap of an envelope whose payload cap is payloadCap: the base64 payload plus the largest
// possible signature list and the fixed JSON around them.
func OuterCap(payloadCap int) int {
	return (payloadCap+2)/3*4 + maxEntries*entryFixed + outerFixed
}

// Parse runs steps 1 and 2: the outer size cap, then the envelope as JCS-S with its fixed schema. Every schema error
// is enc_invalid (section 1.4 step 2), except caps (size_exceeded) and non-canonical base64 (enc_not_canonical).
func Parse(blob []byte, payloadCap int) (*Envelope, error) {
	if len(blob) > OuterCap(payloadCap) {
		return nil, reason.New(reason.SizeExceeded)
	}
	v, err := jcss.Parse(blob, jcss.Options{MaxBytes: OuterCap(payloadCap)})
	if err != nil {
		return nil, err
	}
	env := &Envelope{}
	var havePayload, haveSigs bool
	for _, m := range v.Obj {
		switch m.Name {
		case "payload":
			if m.Val.Kind != jcss.String {
				return nil, reason.New(reason.EncInvalid)
			}
			p, err := jcss.DecodeB64(m.Val.Str, payloadCap)
			if err != nil {
				return nil, err
			}
			env.Payload, havePayload = p, true
		case "sigs":
			if m.Val.Kind != jcss.Array || len(m.Val.Arr) == 0 {
				return nil, reason.New(reason.EncInvalid)
			}
			if len(m.Val.Arr) > maxEntries {
				return nil, reason.New(reason.SizeExceeded)
			}
			for i := range m.Val.Arr {
				e, err := parseEntry(&m.Val.Arr[i])
				if err != nil {
					return nil, err
				}
				env.Entries = append(env.Entries, e)
			}
			haveSigs = true
		default:
			return nil, reason.New(reason.EncInvalid) // an unknown member
		}
	}
	if !havePayload || !haveSigs {
		return nil, reason.New(reason.EncInvalid)
	}
	return env, nil
}

func parseEntry(v *jcss.Value) (Entry, error) {
	if v.Kind != jcss.Object {
		return Entry{}, reason.New(reason.EncInvalid)
	}
	t, ok := v.Get("t")
	if !ok || t.Kind != jcss.String {
		return Entry{}, reason.New(reason.EncInvalid)
	}
	e := Entry{T: t.Str}
	allowed := map[string]int{}
	switch e.T {
	case TypeSSHSig:
		allowed = map[string]int{"sig": maxSigBlob}
	case TypeKeyClerk:
		allowed = map[string]int{"proof": maxProof}
	case TypeWebAuthn:
		// Section 12.1 caps; sig is read up to 128 bytes so that a wrong length is judged at the schema step
		// (field_invalid), not here.
		allowed = map[string]int{"key": 192, "authdata": 128, "cdj": 640, "sig": 128}
	default:
		return Entry{}, reason.New(reason.EncInvalid) // an unknown t
	}
	seen := 0
	for _, m := range v.Obj {
		if m.Name == "t" {
			continue
		}
		cap, ok := allowed[m.Name]
		if !ok || m.Val.Kind != jcss.String {
			return Entry{}, reason.New(reason.EncInvalid) // a member that does not belong to this t
		}
		b, err := jcss.DecodeB64(m.Val.Str, cap)
		if err != nil {
			return Entry{}, err
		}
		seen++
		switch m.Name {
		case "sig":
			e.Sig = b
		case "proof":
			e.Proof = b
		case "key":
			e.Key = b
		case "authdata":
			e.AuthData = b
		case "cdj":
			e.CDJ = b
		}
	}
	if seen != len(allowed) {
		return Entry{}, reason.New(reason.EncInvalid) // a missing member
	}
	return e, nil
}

// classRank orders the entry classes of section 1.2: the furthest class an entry reached decides the refusal.
var classRank = map[string]int{
	reason.EncInvalid:    0,
	reason.SizeExceeded:  0,
	reason.SigAlgorithm:  1,
	reason.SigNamespace:  2,
	reason.SigKeyUnknown: 3,
	reason.SigNoPresence: 4,
	reason.SigInvalid:    5,
}

// Classified is the result of step 3.
type Classified struct {
	Signers [][]byte        // raw 32-byte keys of the valid entries, each once (section 1.2: a key counts once)
	Keys    []ssh.PublicKey // the matching keys, same order
}

// Has reports whether raw signed.
func (c *Classified) Has(raw []byte) bool {
	for _, s := range c.Signers {
		if bytes.Equal(s, raw) {
			return true
		}
	}
	return false
}

// Classify runs step 3: every sshsig entry is verified against the union key set; at least one must be valid,
// otherwise the code of the furthest class any entry reached. Entries of other types are not valid here (their
// objects classify them themselves).
func Classify(env *Envelope, namespace string, keys []ssh.PublicKey, o sshsig.Options) (*Classified, error) {
	out := &Classified{}
	furthest, code := -1, reason.SigAlgorithm
	for _, e := range env.Entries {
		if e.T != TypeSSHSig {
			if furthest < 1 {
				furthest, code = 1, reason.SigAlgorithm
			}
			continue
		}
		k, err := sshsig.Verify(e.Sig, env.Payload, namespace, keys, o)
		if err != nil {
			c := reason.Of(err)
			if r, ok := classRank[c]; ok && r > furthest {
				furthest, code = r, c
			}
			continue
		}
		raw, ok := sshsig.RawKey(k)
		if !ok || out.Has(raw) {
			continue
		}
		out.Signers = append(out.Signers, raw)
		out.Keys = append(out.Keys, k)
	}
	if len(out.Signers) == 0 {
		return nil, reason.New(code)
	}
	return out, nil
}

// Encode emits the canonical envelope of a payload and its binary SSHSIG blobs (JCS-S: members and entry members
// in byte order, padded base64).
func Encode(payload []byte, sigs ...[]byte) []byte {
	var b bytes.Buffer
	b.WriteString(`{"payload":"`)
	b.WriteString(base64.StdEncoding.EncodeToString(payload))
	b.WriteString(`","sigs":[`)
	for i, s := range sigs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"sig":"`)
		b.WriteString(base64.StdEncoding.EncodeToString(s))
		b.WriteString(`","t":"sshsig"}`)
	}
	b.WriteString(`]}`)
	return b.Bytes()
}
