package objects

import (
	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Holder constants (section 18, 1.6).
const (
	NSHolder     = "jumpcheck-holder-v1"
	HolderCap    = 1024
	HolderMaxWin = 400 * 86400
)

func holderSchema() schema {
	return schema{
		{"principal", true, strV(jcss.DefaultStr, rePrinc.MatchString)},
		{"key_fp", true, fpV()},
		{"kind", true, enumV("native", "passkey", "reader")},
		{"rp", false, strV(253, func(s string) bool { return hostName(s, 2) })},
		{"serial", true, serialV()},
		{"enrolled", true, timeV()}, {"not_after", true, timeV()},
	}
}

// Holder is a parsed holder payload.
type Holder struct {
	Payload                 []byte
	Envelope                []byte // the envelope it was verified from, exact bytes
	Fleet, Principal, KeyFP string
	Kind                    string
	RP                      string // passkey: the relying party id it was registered for
	Enrolled, NotAfter      int64
}

// VerifyHolder checks a holder envelope (section 18). Its home fleet is this fleet (the manifest's enrolment role)
// or a peer with an acceptance in force (that acceptance's peer_enrolment).
func VerifyHolder(st *FleetState, blob []byte) (*Holder, error) { return verifyHolder(st, blob, false) }

// VerifyHolderKept checks a holder as a kept object: signatures and schema, the lifetime cap but not the window
// (whether it is in force is the caller's check at its own time).
func VerifyHolderKept(st *FleetState, blob []byte) (*Holder, error) {
	return verifyHolder(st, blob, true)
}

// verifyHolder: inBundle keeps a holder outside its window (section 18: kept, not in force; a ticket on it gets
// holder_unregistered), so only the lifetime cap applies there.
func verifyHolder(st *FleetState, blob []byte, inBundle bool) (*Holder, error) {
	env, err := envelope.Parse(blob, HolderCap)
	if err != nil {
		return nil, err
	}
	man, err := st.Stored()
	if err != nil {
		return nil, err
	}
	if man == nil {
		return nil, reason.New(reason.ManifestChain)
	}
	// Step 3: the union of every enrolment key set this node trusts.
	roles := []*Role{man.Role("enrolment")}
	for _, a := range st.Acceptances {
		if !a.Withdrawn {
			roles = append(roles, a.PeerEnrolment())
		}
	}
	var keys []ssh.PublicKey
	for _, r := range roles {
		keys = append(keys, r.PubKeys()...)
	}
	uv := func(k ssh.PublicKey) bool {
		raw, _ := sshsig.RawKey(k)
		for _, r := range roles {
			if r.UV && r.Has(raw) {
				return true
			}
		}
		return false
	}
	cls, err := envelope.Classify(env, NSHolder, keys, sigOpts(uv))
	if err != nil {
		return nil, err
	}
	v, err := payloadSteps(env.Payload, NSHolder, HolderCap, holderSchema())
	if err != nil {
		return nil, err
	}
	h := &Holder{Payload: env.Payload, Envelope: blob, Fleet: str(v, "fleet"), Principal: str(v, "principal"), KeyFP: str(v, "key_fp"),
		Kind: str(v, "kind"), RP: str(v, "rp"), Enrolled: num(v, "enrolled"), NotAfter: num(v, "not_after")}
	if _, ok := v.Get("rp"); h.Kind == "passkey" && !ok {
		return nil, reason.New(reason.FieldMissing)
	}
	// Step 8: the home fleet.
	role, peer := man.Role("enrolment"), (*Acceptance)(nil)
	if h.Fleet != st.Fleet {
		if peer = st.InForce(h.Fleet); peer == nil {
			return nil, reason.New(reason.WrongFleet)
		}
		role = peer.PeerEnrolment()
	}
	if inBundle {
		if h.NotAfter-h.Enrolled > HolderMaxWin {
			return nil, reason.New(reason.LifetimeExceeded)
		}
	} else if err := window(h.Enrolled, h.NotAfter, st.Now, st.Skew, HolderMaxWin); err != nil {
		return nil, err
	}
	if countSigners(cls, role) < role.K {
		return nil, reason.New(reason.SigThreshold)
	}
	if peer != nil && !peer.Lists("principals", h.Principal) {
		return nil, reason.New(reason.PeerPrincipalUnmapped)
	}
	return h, nil
}
