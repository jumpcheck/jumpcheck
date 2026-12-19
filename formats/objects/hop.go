package objects

import (
	"bytes"
	"encoding/base64"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Hop statements (decision R-D2, docs/decisions/2026-12-08-reverse-tunnel.md; H16): the previous node proves
// it handed this connection on, by a statement its host key signs over a nonce the receiving node sent first. Under
// policy pred_auth key, step 11 at p > 0 needs one.
const (
	NSHop       = "jumpcheck-hop-v1"
	HopCap      = 1024 // the envelope on the wire, outer
	hopPayload  = 512
	HopNonceLen = 16
)

// HopStatement is what the sending node states; Sign fills nothing else.
type HopStatement struct {
	Fleet, Node, To string
	Nonce, SID      []byte
	T               int64
	KeyFP, TicketID string
	Seg, Pos        int
}

func b64s(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Payload is the statement's canonical payload.
func (h HopStatement) Payload() ([]byte, error) {
	return jcss.Encode(jcss.Obj{"v": 1, "typ": NSHop, "fleet": h.Fleet, "node": h.Node, "to": jcss.Obj{"node": h.To},
		"nonce": b64s(h.Nonce), "t": h.T, "sid": b64s(h.SID), "key_fp": h.KeyFP, "kind": "ticket",
		"ticket_id": h.TicketID, "seg": int64(h.Seg), "pos": int64(h.Pos)})
}

// HopNonce returns the nonce a statement envelope names, unverified (the verifier's replay: the receiving node's
// host-signed record already says the statement came on its connection).
func HopNonce(env []byte) []byte {
	e, err := envelope.Parse(env, hopPayload)
	if err != nil {
		return nil
	}
	v, err := jcss.Parse(e.Payload, jcss.Options{MaxBytes: hopPayload})
	if err != nil {
		return nil
	}
	n, _ := jcss.DecodeB64(str(v, "nonce"), HopNonceLen)
	return n
}

// verifyHop is step 11 under pred_auth key: the statement verifies under the host key of a member M of group pred,
// and binds this connection's nonce, this node, the holder key, the ticket, the segment and the previous position.
// A direct arrival's source must be one of M's own egress addresses. It returns M.
func verifyHop(st *FleetState, topo *Topology, self string, env, nonce []byte, pred, keyFP, ticketID string,
	seg, pos int, source string) (string, error) {
	bad := reason.New(reason.HopProof)
	if len(env) == 0 || len(env) > HopCap || len(nonce) != HopNonceLen {
		return "", bad
	}
	e, err := envelope.Parse(env, hopPayload)
	if err != nil || len(e.Entries) != 1 || e.Entries[0].T != envelope.TypeSSHSig {
		return "", bad
	}
	k, err := sshsig.PublicKey(e.Entries[0].Sig)
	if err != nil {
		return "", bad
	}
	var m *Member
	for i := range topo.Members {
		if topo.Members[i].Group == pred && topo.Members[i].HostKey == Fingerprint(k.Marshal()) {
			m = &topo.Members[i]
		}
	}
	if m == nil {
		return "", bad
	}
	if _, err := sshsig.Verify(e.Entries[0].Sig, e.Payload, NSHop, []ssh.PublicKey{k}, sshsig.Options{}); err != nil {
		return "", bad
	}
	v, err := jcss.Parse(e.Payload, jcss.Options{MaxBytes: hopPayload})
	if err != nil {
		return "", bad
	}
	to, _ := v.Get("to")
	n, _ := jcss.DecodeB64(str(v, "nonce"), HopNonceLen)
	if num(v, "v") != 1 || str(v, "typ") != NSHop || str(v, "fleet") != st.Fleet || str(v, "node") != m.Node ||
		to == nil || str(to, "node") != self || !bytes.Equal(n, nonce) || str(v, "key_fp") != keyFP ||
		str(v, "kind") != "ticket" || str(v, "ticket_id") != ticketID || num(v, "seg") != int64(seg) ||
		num(v, "pos") != int64(pos) {
		return "", bad
	}
	if source != "" && !contains(m.Egress, source) { // R-D4: the address stays, and must be M's own
		return "", reason.New(reason.PathPredecessor)
	}
	return m.Node, nil
}
