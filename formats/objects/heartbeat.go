package objects

import (
	"github.com/jumpcheck/jumpcheck/data"
	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Heartbeat constants (section 8).
const (
	NSHeartbeat  = "jumpcheck-heartbeat-v1"
	HeartbeatCap = 8192
	// CountersMax is the most members `counters` may hold.
	CountersMax = 48
)

// HeartbeatFlags are the values of `flags` (section 8).
var HeartbeatFlags = []string{"feed_stale", "time_unauthenticated", "time_unsynced", "audit_low", "reset_pending",
	"break_glass_used", "listen_retry"}

// CounterNames are the counter names a heartbeat may carry: data/counters.toml, shared by the node, the controller
// and the vectors.
var CounterNames = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range data.CounterNames() {
		m[n] = true
	}
	return m
}()

// HeartbeatPost is the body a node POSTs to the controller: the signed envelope, and the consistency proof from
// proof_from (the checkpoint size the node last saw accepted) to the heartbeat's checkpoint, hashes in base64.
type HeartbeatPost struct {
	Envelope  string   `json:"envelope"`
	ProofFrom uint64   `json:"proof_from"`
	Proof     []string `json:"proof"`
}

// HeartbeatSeen is what the controller keeps of the last accepted heartbeat of one node.
type HeartbeatSeen struct {
	Seq, Boot                  uint64
	Bundle, Manifest, Topology uint64
	TPM                        uint64
	HasTPM                     bool
	CheckpointSize             uint64
	CheckpointRoot             merkle.Hash
	ResetNonce                 []byte
}

// Heartbeat is a verified heartbeat.
type Heartbeat struct {
	Payload []byte
	V       *jcss.Value
	Node    string
	Seen    HeartbeatSeen
	Flags   map[string]bool
	Counter map[string]uint64
}

func countersV(v *jcss.Value) error {
	if v.Kind != jcss.Object {
		return invalid()
	}
	if len(v.Obj) > CountersMax {
		return tooBig()
	}
	for i := range v.Obj {
		if !CounterNames[v.Obj[i].Name] {
			return invalid()
		}
		if err := uintIn(0, jcss.MaxInt)(&v.Obj[i].Val); err != nil {
			return err
		}
	}
	return nil
}

func heartbeatSchema() schema {
	return schema{
		{"node", true, idV()},
		{"seq", true, serialV()},
		{"time", true, timeV()},
		{"boot_count", true, uintIn(0, jcss.MaxInt)},
		{"tpm_counter", false, uintIn(0, jcss.MaxInt)},
		{"bundle_serial", true, serialV()}, {"manifest_serial", true, serialV()}, {"topology_serial", true, serialV()},
		{"floor", true, timeV()},
		{"reset_nonce", true, b64V(16, 16)},
		{"version", true, strV(jcss.DefaultStr, func(s string) bool { _, ok := ParseVersion(s); return ok })},
		{"binary_digest", true, digestV()},
		{"checkpoint", true, objV(schema{{"size", true, uintIn(0, jcss.MaxInt)}, {"root", true, b64V(32, 32)}})},
		{"spool", true, objV(schema{{"evidence_from", true, uintIn(0, jcss.MaxInt)},
			{"bytes", true, uintIn(0, jcss.MaxInt)}, {"gaps", true, uintIn(0, jcss.MaxInt)}})},
		{"flags", true, setV(0, len(HeartbeatFlags), enumV(HeartbeatFlags...))},
		{"counters", true, countersV},
		{"isolation", false, objV(isolationSchema())}, // J12
	}
}

// IsolationNS are the namespaces a worker can be separated by (SPEC-node-split 6.3).
var IsolationNS = []string{"user", "net", "pid", "ipc"}

func isolationSchema() schema {
	return schema{{"mode", true, enumV("split", "dev_unsandboxed")}, {"ns", true, setV(0, 4, enumV(IsolationNS...))},
		{"uid_separated", true, boolV}, {"landlock_abi", true, uintIn(0, 255)}, {"seccomp", true, boolV}}
}

// VerifyHeartbeat runs the controller's checks of section 8 in its order: sig_key_unknown, wrong_node,
// heartbeat_replay, state_rollback, sig_key_binding, checkpoint_inconsistent. last is the node's last accepted
// heartbeat (nil for the first one); proof is the consistency proof from last's checkpoint to this one, which the
// controller takes from the log sync. It changes no state: the caller keeps hb.Seen.
func VerifyHeartbeat(st *FleetState, last *HeartbeatSeen, blob []byte, proof []merkle.Hash) (*Heartbeat, error) {
	if len(blob) > HeartbeatCap+2048 {
		return nil, reason.New(reason.SizeExceeded)
	}
	env, err := envelope.Parse(blob, HeartbeatCap)
	if err != nil {
		return nil, err
	}
	if len(env.Entries) != 1 {
		return nil, reason.New(reason.SizeExceeded)
	}
	top, err := st.StoredTopology()
	if err != nil || top == nil {
		return nil, reason.New(reason.ManifestMismatch) // no topology held: as for bundles
	}
	// Step 3: the key set is every member's host key; the signature blob names its key, which must be one of them.
	var keys []ssh.PublicKey
	var signer ssh.PublicKey
	if e := env.Entries[0]; e.T == envelope.TypeSSHSig {
		if k := sigKey(e.Sig); k != nil {
			fp := Fingerprint(k.Marshal())
			for _, m := range top.Members {
				if m.HostKey == fp {
					keys, signer = append(keys, k), k
					break
				}
			}
		}
	}
	if _, err := envelope.Classify(env, NSHeartbeat, keys, sshsig.Options{}); err != nil {
		return nil, err
	}
	v, err := payloadSteps(env.Payload, NSHeartbeat, HeartbeatCap, heartbeatSchema())
	if err != nil {
		return nil, err
	}
	if str(v, "fleet") != st.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	node := str(v, "node")
	m := top.Member(node)
	if m == nil {
		return nil, reason.New(reason.WrongNode)
	}
	cp, _ := v.Get("checkpoint")
	hb := &Heartbeat{Payload: env.Payload, V: v, Node: node, Flags: map[string]bool{}, Counter: map[string]uint64{}}
	s := &hb.Seen
	s.Seq, s.Boot = uint64(num(v, "seq")), uint64(num(v, "boot_count"))
	s.Bundle, s.Manifest, s.Topology = uint64(num(v, "bundle_serial")), uint64(num(v, "manifest_serial")),
		uint64(num(v, "topology_serial"))
	if _, ok := v.Get("tpm_counter"); ok {
		s.TPM, s.HasTPM = uint64(num(v, "tpm_counter")), true
	}
	s.CheckpointSize = uint64(num(cp, "size"))
	copy(s.CheckpointRoot[:], b64(cp, "root"))
	s.ResetNonce = b64(v, "reset_nonce")
	if f, ok := v.Get("flags"); ok {
		for _, x := range f.Arr {
			hb.Flags[x.Str] = true
		}
	}
	if c, ok := v.Get("counters"); ok {
		for _, x := range c.Obj {
			hb.Counter[x.Name] = uint64(x.Val.Num)
		}
	}
	if last != nil {
		if s.Seq <= last.Seq {
			return nil, reason.New(reason.HeartbeatReplay)
		}
		if s.Boot < last.Boot || s.Bundle < last.Bundle || s.Manifest < last.Manifest || s.Topology < last.Topology ||
			(last.HasTPM && (!s.HasTPM || s.TPM < last.TPM)) || s.CheckpointSize < last.CheckpointSize {
			return nil, reason.New(reason.StateRollback)
		}
	}
	if Fingerprint(signer.Marshal()) != m.HostKey {
		return nil, reason.New(reason.SigKeyBinding)
	}
	if last != nil && last.CheckpointSize > 0 {
		same := s.CheckpointSize == last.CheckpointSize
		if (same && s.CheckpointRoot != last.CheckpointRoot) || (!same &&
			merkle.VerifyConsistency(last.CheckpointSize, s.CheckpointSize, last.CheckpointRoot, s.CheckpointRoot, proof) != nil) {
			return nil, reason.New(reason.CheckpointInconsistent)
		}
	}
	return hb, nil
}

// UploadPost is the body of a node's log upload (SPEC-formats 8, J9): a batch of stored leaves from index From, the
// epoch key files of the batch's epoch leaves in order, and the node's checkpoint at the batch's end.
type UploadPost struct {
	From       uint64   `json:"from"`
	Leaves     []string `json:"leaves"`
	KeyFiles   []string `json:"key_files"`
	Checkpoint string   `json:"checkpoint"`
}

// Upload caps (J9).
const (
	UploadBodyCap   = 4 << 20
	UploadMaxLeaves = 1024
)
