package node

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// hopHello runs on a hop channel before the relay starts (H16, decision R-D2). The next node speaks first: either its
// SSH version line, which is returned as pre for the client to receive first, or a nonce line under pred_auth key,
// which this node answers with a hop statement signed by its host key and keeps from the client. It reads the first
// line byte by byte, so nothing after it is taken from the socket (SPEC-node-split 4.5, SR-4): the socket can be
// handed to a worker afterwards.
func (n *Node) hopHello(out net.Conn, lg *login, sess *objects.Session, target string) (pre []byte, err error) {
	_ = out.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = out.SetReadDeadline(time.Time{}) }()
	line := make([]byte, 0, 64)
	for b := make([]byte, 1); ; {
		if _, err := io.ReadFull(out, b); err != nil {
			return nil, err
		}
		line = append(line, b[0])
		if b[0] == '\n' {
			break
		}
		if len(line) >= 256 {
			return nil, errBanner
		}
	}
	if !bytes.HasPrefix(line, []byte(hopNonceLine)) {
		return line, nil
	}
	nonce, err := base64.StdEncoding.DecodeString(string(bytes.TrimRight(line[len(hopNonceLine):], "\r\n")))
	if err != nil || len(nonce) != objects.HopNonceLen {
		n.count("hop_nonce_invalid")
		return nil, errBanner
	}
	to := ""
	if sess.Topology != nil {
		for _, m := range sess.Topology.Members {
			for _, l := range m.Listen {
				if l == target {
					to = m.Node
				}
			}
		}
	}
	h := objects.HopStatement{Fleet: n.cfg.State.Fleet, Node: n.cfg.State.Node.Bundle.Node, To: to, Nonce: nonce,
		SID: lg.rawSID, T: n.cfg.Now(), KeyFP: objects.Fingerprint(lg.cert.Key.Marshal()), TicketID: sess.TicketID,
		Seg: sess.Seg, Pos: sess.Pos}
	payload, err := h.Payload()
	if err != nil {
		return nil, err
	}
	sig, err := sshsig.Sign(n.cfg.HostKey, objects.NSHop, payload) // the monitor's operation once privileges split
	if err != nil {
		return nil, err
	}
	env := envelope.Encode(payload, sig)
	if len(env) > objects.HopCap {
		return nil, errBanner
	}
	frame := binary.BigEndian.AppendUint16([]byte(hopFrame), uint16(len(env)))
	if _, err := out.Write(append(frame, env...)); err != nil {
		return nil, err
	}
	n.count("hop_statement")
	return nil, nil
}
