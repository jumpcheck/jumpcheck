package node

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jumpcheck/jumpcheck/data"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// HeartbeatLog is what a heartbeat reads from the node's audit log: its head, and the consistency proof from a size
// the controller already holds (SPEC-formats 8 `checkpoint`; the controller checks the proof).
type HeartbeatLog interface {
	Head() (uint64, merkle.Hash)
	// Consistency returns the proof from size from to size to (the heartbeat's checkpoint size, never the live
	// head: the log grows between building a heartbeat and sending it).
	Consistency(from, to uint64) ([]merkle.Hash, error)
}

// heartbeatReply is the controller's answer to a refused heartbeat: the reason code, and for checkpoint_inconsistent
// the checkpoint size it last accepted, so the node can send the proof from there.
type heartbeatReply struct {
	Code     string `json:"code"`
	LastSize uint64 `json:"last_size"`
}

// counters maps the node's own counters onto the registry of data/counters.toml (SPEC-formats 8: only registered
// names travel, counted since this start). preauth_suppressed has no source yet and is left out.
func (n *Node) counters() jcss.Obj {
	own := map[string]int64{}
	n.Counters.Range(func(k, v any) bool { own[k.(string)] = v.(*atomic.Int64).Load(); return true })
	out := jcss.Obj{}
	for _, c := range data.CounterRegistry() {
		var sum int64
		switch {
		case c.Kind == "verdict":
			for _, r := range c.Reasons {
				sum += own["auth_refused:"+r] + own["open_refused:"+r]
			}
		case c.Name == "break_glass_used":
			sum = own["break_glass"]
		case c.Kind == "event": // counted under their own name: the log upload (J9), the split (J12)
			sum = own[c.Name]
		case c.Name == "preauth_fail":
			for k, v := range own {
				if strings.HasPrefix(k, "conn_refused:") {
					sum += v
				}
			}
		default:
			continue
		}
		out[c.Name] = sum
	}
	return out
}

// Heartbeat builds and signs the node's heartbeat with its host key. The sequence number is persisted before the
// heartbeat leaves, so no restart sends a seq twice; without a state file there is no heartbeat (boot_count and seq
// must survive a restart, S5).
func (n *Node) Heartbeat(log HeartbeatLog, binaryDigest string) (blob []byte, size uint64, err error) {
	n.locked(func(st *objects.FleetState) {
		if n.state == nil {
			err = errors.New("node: heartbeats need a state file (-state): boot_count and seq are persisted")
			return
		}
		man, e := st.Stored()
		top, e2 := st.StoredTopology()
		if e != nil || e2 != nil || man == nil || top == nil {
			err = errors.New("node: no manifest or topology in force")
			return
		}
		n.state.Seq++
		if e := n.state.save(n.cfg.StatePath); e != nil {
			n.state.Seq--
			err = reason.New("state_write")
			return
		}
		var root merkle.Hash
		size, root = log.Head()
		flags := []any{}
		for _, f := range []struct {
			on   bool
			name string
		}{
			{n.Count("break_glass") > 0, "break_glass_used"}, {st.Node.Reset != nil, "reset_pending"},
			{!n.clk.Authenticated, "time_unauthenticated"}, {!n.clk.Synced, "time_unsynced"},
		} {
			if f.on {
				flags = append(flags, f.name)
			}
		}
		var from, spooled uint64
		if n.cfg.Spool != nil {
			from, spooled = n.cfg.Spool()
		}
		p := jcss.Obj{"v": 1, "typ": objects.NSHeartbeat, "fleet": st.Fleet, "node": st.Bundle.Node,
			"seq": int64(n.state.Seq), "time": st.Now, "boot_count": int64(n.state.Boot),
			"bundle_serial": int64(st.Bundle.HighWater), "manifest_serial": int64(man.Serial),
			"topology_serial": int64(top.Serial), "floor": st.Node.Floor,
			"reset_nonce": base64.StdEncoding.EncodeToString(st.Node.ResetNonce), "version": Version,
			"binary_digest": binaryDigest,
			"checkpoint":    jcss.Obj{"size": int64(size), "root": base64.StdEncoding.EncodeToString(root[:])},
			// Evidence is never dropped from the spool: it is the log itself, so gaps stays 0 (L2).
			"spool": jcss.Obj{"evidence_from": int64(from), "bytes": int64(spooled), "gaps": 0},
			"flags": flags, "counters": n.counters()}
		if n.cfg.Isolation != nil { // J12: what the isolation probe showed at start
			p["isolation"] = jcss.Obj(n.cfg.Isolation.Obj())
		}
		var pb, sig []byte
		if pb, err = jcss.Encode(p); err != nil {
			return
		}
		if sig, err = sshsig.Sign(n.cfg.HostKey, objects.NSHeartbeat, pb); err != nil {
			return
		}
		blob = envelope.Encode(pb, sig)
	})
	return blob, size, err
}

// Heartbeats sends a signed heartbeat to url every interval until ctx ends. The node opens no listener for this: it
// dials out, as it does for its bundle (O5). A refused heartbeat is counted by its code; checkpoint_inconsistent with
// the controller's last accepted size is answered once with the proof from that size.
func (n *Node) Heartbeats(ctx context.Context, url string, every time.Duration, log HeartbeatLog, binaryDigest string) error {
	u, cl, err := controllerClient("heartbeat", url)
	if err != nil {
		return err
	}
	var acked uint64
	send := func(blob []byte, from, to uint64) (int, heartbeatReply, error) {
		var rep heartbeatReply
		body := objects.HeartbeatPost{Envelope: base64.StdEncoding.EncodeToString(blob), ProofFrom: from, Proof: []string{}}
		proof, err := log.Consistency(from, to)
		if err != nil {
			return 0, rep, err
		}
		for _, h := range proof {
			body.Proof = append(body.Proof, base64.StdEncoding.EncodeToString(h[:]))
		}
		b, _ := json.Marshal(body)
		c, cancel := context.WithTimeout(ctx, every)
		defer cancel()
		req, err := http.NewRequestWithContext(c, http.MethodPost, u.String(), bytes.NewReader(b))
		if err != nil {
			return 0, rep, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "jumpcheck-node")
		resp, err := cl.Do(req)
		if err != nil {
			return 0, rep, err
		}
		defer resp.Body.Close()
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = json.Unmarshal(rb, &rep)
		return resp.StatusCode, rep, nil
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		blob, size, err := n.Heartbeat(log, binaryDigest)
		if err != nil {
			n.count("heartbeat:build_failed")
		} else {
			code, rep, err := send(blob, acked, size)
			if err == nil && code == http.StatusConflict && rep.Code == reason.CheckpointInconsistent &&
				rep.LastSize != acked && rep.LastSize <= size {
				// The controller holds another size than this node thought (a controller restart, a lost reply):
				// the same heartbeat once more, with the proof from the size it holds. Its seq is not reused: the
				// first one was refused before it was recorded.
				acked = rep.LastSize
				code, rep, err = send(blob, acked, size)
			}
			switch {
			case err != nil:
				n.count("heartbeat:send_failed")
			case code == http.StatusNoContent || code == http.StatusOK:
				acked = size
				n.count("heartbeat:accepted")
			default:
				n.count(fmt.Sprintf("heartbeat:refused:%s", codeOr(rep.Code, code)))
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func codeOr(code string, status int) string {
	if code != "" && len(code) <= 32 {
		return code
	}
	return fmt.Sprintf("http_%d", status)
}
