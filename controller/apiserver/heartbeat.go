package apiserver

import (
	"bytes"

	"fmt"

	"log"
	"strconv"

	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// heartbeatBodyCap bounds a heartbeat POST: the envelope (at most 8192 bytes of payload and one signature) and a
// consistency proof of at most 64 hashes, in base64 inside JSON.
const heartbeatBodyCap = 32 << 10

// heartbeatState is the fleet state VerifyHeartbeat needs: the fleet id and the newest manifest and topology
// payloads. Called with f locked.
func (f *Fleet) heartbeatState(now, skew int64) *objects.FleetState {
	st := &objects.FleetState{Fleet: f.ID, Now: now, Skew: skew}
	if len(f.Manifests) > 0 {
		if env, err := envelope.Parse(f.Manifests[len(f.Manifests)-1], objects.ManifestCap); err == nil {
			st.Manifests = [][]byte{env.Payload}
		}
	}
	if len(f.Topologies) > 0 {
		if env, err := envelope.Parse(f.Topologies[len(f.Topologies)-1], objects.TopologyCap); err == nil {
			st.Topologies = [][]byte{env.Payload}
		}
	}
	return st
}

// postHeartbeat takes a node's signed heartbeat (SPEC-formats 8). The node dials out to send it, so it needs no
// listener besides SSH (O5); the host-key signature is the authentication, and seq the replay guard. Refusals are
// 409 with the reason code; checkpoint_inconsistent also gives the checkpoint size last accepted, so the node can
// send the proof from there. Accepted heartbeats replace the node's previous one for GET .../heartbeats (T0).
func (s *Server) postHeartbeat(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	f := s.Fleets[r.PathValue("fleet")]
	if f == nil {
		problem(w, http.StatusNotFound, "fleet-unknown", "Fleet unknown", "This controller does not host the fleet.",
			"", "Check the fleet id in the node's -heartbeat URL.", "fleet-operator")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, heartbeatBodyCap+1))
	var in objects.HeartbeatPost
	if err != nil || len(body) > heartbeatBodyCap || json.Unmarshal(body, &in) != nil || len(in.Proof) > 64 {
		badRequest(w, "A heartbeat is a JSON body of at most 32 KiB: envelope, proof_from and proof (at most 64 hashes).")
		return
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(in.Envelope)
	if err != nil {
		badRequest(w, "envelope is standard base64.")
		return
	}
	var proof []merkle.Hash
	for _, p := range in.Proof {
		b, err := base64.StdEncoding.Strict().DecodeString(p)
		if err != nil || len(b) != len(merkle.Hash{}) {
			badRequest(w, "Each proof hash is 32 bytes in standard base64.")
			return
		}
		var h merkle.Hash
		copy(h[:], b)
		proof = append(proof, h)
	}
	now := s.now()
	f.Lock()
	defer f.Unlock()
	if f.Seen == nil {
		f.Seen = map[string]*objects.HeartbeatSeen{}
	}
	// The node names itself inside the signed payload; the last heartbeat is looked up by that name and the check
	// binds the signer to it (sig_key_binding), so a node cannot read or move another node's record.
	var last *objects.HeartbeatSeen
	var named string // the node the payload names; bound to the signer by the checks below
	if env, err := envelope.Parse(blob, objects.HeartbeatCap); err == nil {
		if named = payloadNode(env.Payload); named != "" {
			last = f.Seen[named]
		}
	}
	if last != nil && in.ProofFrom != last.CheckpointSize {
		proof = nil // a proof from another size proves nothing here: refused below as inconsistent if the log grew
	}
	hb, err := objects.VerifyHeartbeat(f.heartbeatState(now, s.Skew), last, blob, proof)
	if err != nil {
		code := reason.Of(err)
		body := map[string]any{"type": "https://jumpcheck.example/problems/heartbeat-refused", "title": "Heartbeat refused",
			"status": http.StatusConflict, "detail": "The heartbeat does not pass SPEC-formats section 8.", "code": code,
			"next_step": "Read the code; a node keeps sending, and the controller raises the alert.", "actor": "fleet-operator"}
		if code == reason.CheckpointInconsistent && last != nil {
			body["last_size"] = last.CheckpointSize
		}
		f.logRefused(named, code)
		// S5: a restored snapshot or state file. Its seq is below the one held as well, so it is refused as a replay
		// until its seq catches up; a heartbeat that is not the last accepted one byte for byte is a new heartbeat
		// signed from older state, kept as the same incident.
		// Only a heartbeat that verifies on its own (signature, the signer bound to the node it names, time) counts:
		// these two checks run before the binding, and another member must not file incidents in a node's name.
		if last != nil && (code == reason.StateRollback ||
			(code == reason.HeartbeatReplay && !bytes.Equal(blob, f.Heartbeats[named].Envelope))) {
			if own, err := objects.VerifyHeartbeat(f.heartbeatState(now, s.Skew), nil, blob, nil); err == nil && own.Node == named {
				f.rollbackIncident(named, last.Boot, blob)
			}
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(body)
		return
	}
	// Red team R9: the heartbeat states the head of the node's log. Where the controller holds that many of the node's
	// leaves, the head must be their root; otherwise the log forked from what the node uploaded. Kept once per size
	// held (a node cannot fill the store), alerted, and refused as an upload would be: 422 with last_size.
	if l := f.Logs[hb.Node]; l != nil && hb.Seen.CheckpointSize > 0 && hb.Seen.CheckpointSize <= uint64(len(l.hashes)) {
		held := uint64(len(l.hashes))
		root := l.front.Root()
		if hb.Seen.CheckpointSize < held {
			root = merkle.Root(l.hashes[:hb.Seen.CheckpointSize])
		}
		if root != hb.Seen.CheckpointRoot {
			f.heartbeatIncident(hb.Node, held, hb.Seen.CheckpointSize, blob)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "https://jumpcheck.example/problems/heartbeat-refused",
				"title": "Heartbeat refused", "status": http.StatusUnprocessableEntity, "code": reason.CheckpointInconsistent,
				"detail":    "The log head the heartbeat states is not the root of the leaves the node uploaded; kept as an incident.",
				"last_size": held, "next_step": "Look at the node: its log lost or changed leaves (O3).", "actor": "fleet-operator"})
			return
		}
	}
	seen := hb.Seen
	f.Seen[hb.Node] = &seen
	f.persistSeen(hb.Node, &seen, now)
	f.Heartbeats[hb.Node] = Heartbeat{Envelope: blob, Received: now}
	w.WriteHeader(http.StatusNoContent)
}

// payloadNode reads the node member of a heartbeat payload, "" when it has none.
func payloadNode(p []byte) string {
	var v struct {
		Node string `json:"node"`
	}
	if json.Unmarshal(p, &v) != nil {
		return ""
	}
	return v.Node
}

// heartbeatIncident keeps a heartbeat whose log head contradicts the uploaded leaves, once per node and size held, and
// raises the alert. The caller holds the fleet lock.
func (f *Fleet) heartbeatIncident(node string, held, size uint64, blob []byte) {
	if f.hbIncidents == nil {
		f.hbIncidents = map[string]uint64{}
	}
	if seen, ok := f.hbIncidents[node]; ok && seen == held {
		return
	}
	f.hbIncidents[node] = held
	p := "incidents/" + node + "-" + strconv.FormatUint(held, 10) + ".heartbeat"
	err := f.put(p, blob)
	log.Printf("ALERT fleet %s: node %s sent a heartbeat whose log head at size %d is not the root of the %d leaves "+
		"held; heartbeat refused, kept at %s (store: %v). Look at the node: its log lost or changed leaves (O3).",
		f.ID, node, size, held, p, err)
}

// seenEvery is how often a node's accepted heartbeat state is persisted at most, unless its boot count changed (S5).
const seenEvery = 300

// SeenPath is where a node's last accepted heartbeat state is kept, so a rollback across a controller restart is seen.
func SeenPath(node string) string { return "seen/" + node + ".json" }

// persistSeen stores a node's accepted heartbeat state when its boot count changed or seenEvery seconds have passed.
// The caller holds the fleet lock. A failed write is logged: the state stays in memory and the next heartbeat retries.
func (f *Fleet) persistSeen(node string, s *objects.HeartbeatSeen, now int64) {
	if f.seenAt == nil {
		f.seenAt = map[string][2]int64{}
	}
	at, ok := f.seenAt[node]
	if ok && at[1] == int64(s.Boot) && now-at[0] < seenEvery {
		return
	}
	b, err := json.Marshal(struct {
		V    int                    `json:"v"`
		Seen *objects.HeartbeatSeen `json:"seen"`
	}{1, s})
	if err == nil {
		err = f.put(SeenPath(node), b)
	}
	if err != nil {
		log.Printf("fleet %s: node %s: heartbeat state not persisted: %v (kept in memory; retried at the next heartbeat)",
			f.ID, node, err)
		return
	}
	f.seenAt[node] = [2]int64{now, int64(s.Boot)}
}

// LoadSeen reads a persisted heartbeat state (SeenPath).
func LoadSeen(b []byte) (*objects.HeartbeatSeen, error) {
	var w struct {
		V    int                    `json:"v"`
		Seen *objects.HeartbeatSeen `json:"seen"`
	}
	if err := json.Unmarshal(b, &w); err != nil || w.V != 1 || w.Seen == nil {
		return nil, fmt.Errorf("heartbeat state: not a v1 record (%v)", err)
	}
	return w.Seen, nil
}

// logRefused logs a refused heartbeat once per node and code, so a node whose every heartbeat is refused shows in the
// controller's journal (box day 1: S5 found none held). The name is the one the payload states, unverified.
func (f *Fleet) logRefused(node, code string) {
	if f.hbRefused == nil {
		f.hbRefused = map[string]string{}
	}
	if len(node) > 64 {
		node = node[:64]
	}
	if f.hbRefused[node] == code || len(f.hbRefused) > 1024 {
		return
	}
	f.hbRefused[node] = code
	log.Printf("fleet %s: heartbeat from %q refused: %s (logged once per node and code)", f.ID, node, code)
}

// rollbackIncident keeps a heartbeat refused as state_rollback, once per node and boot count held, and raises the
// alert (S5). The caller holds the fleet lock.
func (f *Fleet) rollbackIncident(node string, boot uint64, blob []byte) {
	if node == "" {
		return
	}
	if f.rbIncidents == nil {
		f.rbIncidents = map[string]uint64{}
	}
	if seen, ok := f.rbIncidents[node]; ok && seen == boot {
		return
	}
	f.rbIncidents[node] = boot
	p := "incidents/" + node + "-rollback-" + strconv.FormatUint(boot, 10) + ".heartbeat"
	err := f.put(p, blob)
	log.Printf("ALERT fleet %s: node %s sent a heartbeat below the state held (boot count %d): its disk or state file "+
		"was restored to an older copy; heartbeat refused, kept at %s (store: %v) (S5).", f.ID, node, boot, p, err)
}
