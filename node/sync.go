package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Source fetches the node's current bundle envelope (pull only, outbound only: ADR-0007). What it returns is
// untrusted until Apply has verified it: the transport adds confidentiality, never authority.
type Source func(ctx context.Context) ([]byte, error)

// FileSource reads the bundle envelope from a file, for a mirror that something else keeps current (a mesh share, a
// configuration agent, a USB drop at an air-gapped site).
func FileSource(path string) Source {
	return func(context.Context) ([]byte, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readCapped(f)
	}
}

// HTTPSource fetches the bundle envelope with one GET. HTTPS is required, because a bundle names targets,
// principals and approvers; plain HTTP only to a loopback address. Redirects are refused (a redirect to another host
// is how a fetcher gets pointed somewhere it was never configured for), and so are user info and fragments in the URL.
func HTTPSource(raw string) (Source, error) {
	u, cl, err := controllerClient("sync", raw)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "jumpcheck-node")
		resp, err := cl.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("node: sync: %s", resp.Status)
		}
		return readCapped(resp.Body)
	}, nil
}

func readCapped(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, objects.BundleCap+1))
	if err == nil && len(b) > objects.BundleCap {
		err = errors.New("node: sync: bundle above the size cap")
	}
	return b, err
}

// Sync pulls the bundle every interval until ctx ends, and applies it. Fetch failures and refused bundles are
// counters (sync:fetch_failed, sync:refused:<code>), never records: a feed that is down or hostile shows in the
// heartbeat and, past warn_after, as feed_stale; it cannot fill the evidence log.
func (n *Node) Sync(ctx context.Context, src Source, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		n.SyncOnce(ctx, src, every)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SyncOnce is one pull and apply, bounded by timeout.
func (n *Node) SyncOnce(ctx context.Context, src Source, timeout time.Duration) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	b, err := src(c)
	if err != nil {
		n.count("sync:fetch_failed")
		return
	}
	if isTimeReset(b) {
		if err := n.ApplyReset(b); err != nil {
			code := reason.Of(err)
			if code == "" {
				code = "internal"
			}
			n.count("sync:reset_refused:" + code)
		}
		return
	}
	if _, err := n.Apply(b); err != nil {
		code := reason.Of(err)
		if code == "" {
			code = "internal"
		}
		n.count("sync:refused:" + code)
	}
}

// Apply verifies a bundle envelope against the bundle in force (section 5, steps 7 to 11: a serial at or below the
// high-water is serial_rollback), persists the new high-water and floor before the bundle takes effect, makes it the
// bundle in force, writes a bundle_apply record, and re-evaluates every live session and channel (Z2, F3). The
// payload in force again is no change. A newer manifest or topology is not applied here: a bundle compiled against
// one is manifest_mismatch until the node restarts with the new chains.
func (n *Node) Apply(blob []byte) (changed bool, err error) {
	env, err := envelope.Parse(blob, objects.BundleCap)
	if err != nil {
		return false, err
	}
	var rec jcss.Obj
	n.locked(func(st *objects.FleetState) {
		cur := st.Node.Bundle
		if bytes.Equal(env.Payload, cur.Payload) {
			return
		}
		var nb *objects.Bundle
		if nb, err = objects.VerifyBundle(st, st.Bundle, blob); err != nil {
			return
		}
		if n.state != nil {
			prevSerial, prevFloor, prevAp, prevReset := n.state.Bundle, n.state.Floor, n.state.Approval, n.state.Reset
			n.state.Bundle, n.state.Approval = nb.Serial, toApproval(nb.Approval)
			n.state.Reset = nil // VerifyBundle held a pending reset's follow-up to its bounds
			if st.Node.Floor > n.state.Floor {
				n.state.Floor = st.Node.Floor
			}
			if e := n.state.save(n.cfg.StatePath); e != nil {
				n.state.Bundle, n.state.Floor, n.state.Approval, n.state.Reset = prevSerial, prevFloor, prevAp, prevReset
				err = reason.New("state_write")
				return
			}
		}
		prev := cur.Serial
		st.ApplyBundle(nb)
		changed = true
		ser := func(name string) int64 {
			o, _ := nb.Policy.Get(name)
			s, _ := o.Get("serial")
			return int64(s.Num)
		}
		ph, _ := nb.Wrapper.Get("policy_hash")
		rec = jcss.Obj{"v": 1, "kind": "bundle_apply", "t": st.Now, "serial": int64(nb.Serial),
			"digest": objects.Digest(nb.Payload), "policy_hash": ph.Str, "manifest_serial": ser("manifest"),
			"topology_serial": ser("topology"), "prev_serial": int64(prev), "ok": true,
			"approval_seq": int64(nb.Approval.Seq), "grant": nb.Approval.Grant, "deny_hw": nb.Approval.DenyDigest()}
		for lg := range n.live {
			n.recheck(st, lg)
		}
		st.Node.Session = nil
	})
	if changed {
		n.count("bundle_apply")
		_ = n.record(rec)
	}
	return changed, err
}

// recheck re-evaluates one live login against the bundle in force; called with mu held. A login that no longer
// passes steps 1 to 12 is closed with the reason of its first failing check; a channel whose target no longer passes
// step 13, or whose rule, kind or scope changed, is closed with bundle_change. The session's deadline is computed
// again, so a newer bundle also moves the bundle_expired end later.
func (n *Node) recheck(st *objects.FleetState, lg *login) {
	serial := st.Bundle.HighWater
	if lg.serial == serial {
		return
	}
	lg.serial = serial
	sess, err := objects.Recheck(st, objects.AuthRequest{Cert: lg.cert.Marshal(), SID: lg.rawSID, UserSig: lg.userSig,
		Source: lg.src, User: lg.user, Front: lg.via != nil, Hop: lg.hop, Nonce: lg.nonce}, lg.sess)
	if err != nil {
		code := reason.Of(err)
		n.count("revoked:" + code)
		lg.deadline, lg.endWhy = time.Now(), closeReason(code)
		for id, c := range lg.chans {
			c.stop <- lg.endWhy
			delete(lg.chans, id)
		}
		lg.kill()
		return
	}
	for id, c := range lg.chans {
		if !n.channelPasses(st, sess, c) {
			n.count("revoked:channel")
			c.stop <- "bundle_change"
			delete(lg.chans, id)
		}
	}
	lg.sess = sess
	end, why := sessionEnd(int64(lg.cert.ValidBefore), sess, st.Skew, objects.BundleEnd(st))
	lg.deadline, lg.endWhy = lg.at(end), why
	lg.expiry.Reset(time.Until(lg.deadline))
}

// channelPasses is step 13 for a live channel under a (rechecked) session, plus the rule it was opened under: its
// relay (plain, or the Modbus read-only filter) was chosen by that rule's kind.
func (n *Node) channelPasses(st *objects.FleetState, sess *objects.Session, c *liveChan) bool {
	st.Node.Session = sess
	if objects.Open(st, c.target, true) != nil { // on_unsynced governs new opens, not live channels
		return false
	}
	return ruleID(sess.Rule) == c.rule && ruleKind(sess.Rule) == c.kind && sess.Scope == c.scope
}

// closeReason maps a refusal code to the close record's enum (SPEC-formats 10.3).
func closeReason(code string) string {
	switch code {
	case reason.DenyListed, reason.CertExpired, reason.BundleExpired, reason.BreakGlassWindow:
		return code
	case reason.Expired:
		return "ticket_expired"
	}
	return "bundle_change"
}

// liveChan is one relayed channel, for re-evaluation: what it was opened to and under which rule, and how to end it.
type liveChan struct {
	target, rule, kind, scope string
	stop                      chan string // buffered 1: the close reason
}

// controllerClient checks a URL the node dials out to (the bundle pull, the heartbeat) and returns an HTTP client
// for it: https with TLS 1.2 or later, plain http only to a loopback address, no user info, no redirects.
func controllerClient(what, raw string) (*url.URL, *http.Client, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, nil, fmt.Errorf("node: %s URL %q: want https://host/path, no user info, no fragment", what, raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return nil, nil, fmt.Errorf("node: plain http %s only to a loopback address; use https", what)
		}
	default:
		return nil, nil, fmt.Errorf("node: %s URL scheme %q: want https", what, u.Scheme)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return u, &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}, nil
}
