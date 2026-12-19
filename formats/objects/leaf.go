package objects

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strconv"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Audit leaf constants (section 10, 1.6).
const (
	TypLeaf     = "jumpcheck-leaf-v1"
	TypEpochKey = "jumpcheck-epoch-key-v1"
	LeafCap     = 36864
	RecordCap   = 24576
	leafCTMax   = RecordCap + 16
	certMax     = 16384
)

// LeafLog is one log as the verifier holds it: the stored leaves in order, and what their epoch leaves committed to.
type LeafLog struct {
	Leaves [][]byte
	epoch  int64            // current epoch, 0 before the first epoch leaf
	ekc    map[int64][]byte // epoch -> commitment from its epoch leaf
	ekf    map[int64][]byte // epoch -> digest of its key file, from its epoch leaf (J10)
	keys   map[int64][]byte // epoch -> opened epoch key (when the audit key is held and the key file exists)
	opened map[int64]bool   // indices whose record was opened (opener logs: every index)
	open   map[int64]bool   // opener logs: opening indices that have no answer yet

	// bastion logs (section 10.9)
	bastionConfig bool   // a bastion_config record was seen
	bastionSource string // its source: every later configuration and line of the log names the same one
	afterConfig   bool   // the previous record was a bastion_config
	bastionBoot   string // boot and sequence number of the last bastion_line
	bastionSeq    int64
}

// LeafState is the context of op append (generator reading 41): every log of one fleet as stored so far, the epoch
// key files, and the audit private key when the verifier holds it.
type LeafState struct {
	Fleet    string
	Manifest *Manifest
	History  []*Manifest            // accepted manifests, oldest first, for checks at a record's time; empty: Manifest only
	Audit    hpke.PrivateKey        // nil: records are not opened, only the stored-leaf checks run
	KeyFiles map[string][]byte      // "<log>/<epoch>" -> key file bytes
	Readers  []*Holder              // reader holders (kept objects) for the evidence_read checks; nil: skipped
	LeafKeys map[string][]byte      // "<log>/<idx>" -> a disclosed leaf key (auditor bundles, T2 exports)
	Nodes    map[string]*FleetState // per node log: the node's state (manifest, topology, bundle in force) for the auth_ok checks; absent: skipped
	Logs     map[string]*LeafLog
	Heads    map[string]uint64 // per log, the newest cosigned size verified (export records, section 14); nil: not checked
	sids     map[string]bool
	reads    map[string]bool     // request ids receipted in the ctl log
	ctlReads map[int64][2]string // ctl index -> request id and receipt digest of an opened evidence_read
	// alone: one record opened out of its log (OpenRead): the checks on a bastion log's order, which need the records
	// before it, are left to whoever appends the log in order (SPEC-formats 10.9).
	alone bool
}

// Record is an opened record.
type Record struct {
	Kind string
	V    *jcss.Value
}

// asLeaf maps a break of section 10 to leaf_invalid; caps keep size_exceeded and a foreign fleet wrong_fleet
// (generator reading 43).
func asLeaf(err error) error {
	switch reason.Of(err) {
	case "", reason.SizeExceeded, reason.WrongFleet, reason.LeafInvalid, reason.LeafMissing,
		reason.LeafEvidenceInvalid, reason.ReceiptMissing, reason.ReceiptMismatch, reason.OpeningUnlogged:
		return err
	}
	return reason.Carry(reason.New(reason.LeafInvalid), err)
}

func leafSchema() schema {
	return schema{
		{"log", true, logIDV},
		{"idx", true, uintIn(0, jcss.MaxInt)},
		{"epoch", false, uintIn(1, jcss.MaxInt)},
		{"ekc", false, b64V(32, 32)},
		{"ekf", false, b64V(32, 32)},
		{"state", false, objV(schema{{"bundle_serial", true, serialV()}, {"bundle_digest", true, digestV()},
			{"manifest_serial", true, serialV()}, {"topology_serial", true, serialV()}})},
		{"salt", false, b64V(16, 16)},
		{"kc", false, b64V(32, 32)},
		{"ct", false, b64V(leafCTMax, 0)},
		{"rec", false, func(v *jcss.Value) error {
			if v.Kind != jcss.Object {
				return invalid()
			}
			return nil
		}},
	}
}

// Append is op append: the next stored leaf of its log. It checks the stored leaf (size, schema, fleet, position,
// epoch), then, when the audit key is held and the epoch's key file exists, opens and checks the record and its
// evidence. A deleted key file leaves the record closed and the leaf accepted (D1).
func (st *LeafState) Append(stored []byte) (*Record, error) {
	if len(stored) > LeafCap {
		return nil, reason.New(reason.SizeExceeded)
	}
	v, err := payloadSteps(stored, TypLeaf, LeafCap, leafSchema())
	if err != nil {
		return nil, asLeaf(err)
	}
	if str(v, "fleet") != st.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	name, idx, epoch := str(v, "log"), num(v, "idx"), num(v, "epoch")
	lg := st.log(name)
	switch {
	case idx > int64(len(lg.Leaves)):
		return nil, reason.New(reason.LeafMissing)
	case idx < int64(len(lg.Leaves)):
		return nil, reason.New(reason.LeafInvalid)
	}
	_, isEpoch := v.Get("ekc")
	_, hasEKF := v.Get("ekf")
	_, hasSalt := v.Get("salt")
	_, hasKC := v.Get("kc")
	_, hasCT := v.Get("ct")
	_, hasState := v.Get("state")
	_, hasEpoch := v.Get("epoch")
	rv, hasRec := v.Get("rec")
	var rec *Record
	if OpenerID(name) != hasRec || (!hasRec && !hasEpoch) {
		return nil, reason.New(reason.LeafInvalid)
	}
	if hasRec { // an opener log: the record in clear, no sealed member (section 10.1)
		if isEpoch || hasEKF || hasSalt || hasKC || hasCT || hasState || hasEpoch {
			return nil, reason.New(reason.LeafInvalid)
		}
		if rec, err = st.recordValue(rv, name, idx); err != nil {
			return nil, err
		}
		lg.opened[idx] = true
		lg.Leaves = append(lg.Leaves, stored)
		return rec, nil
	}
	if isEpoch {
		if !hasEKF || hasSalt || hasKC || hasCT || epoch <= lg.epoch || (name != "ctl" && !BastionID(name)) != hasState {
			return nil, reason.New(reason.LeafInvalid)
		}
		ekc, ekf := b64(v, "ekc"), b64(v, "ekf")
		if file, ok := st.KeyFiles[name+"/"+strconv.FormatInt(epoch, 10)]; ok && !KeyFileMatches(file, ekf) {
			return nil, reason.New(reason.LeafInvalid) // the key file is not the one the log key signed for (J10)
		}
		if key, ok, err := st.openKeyFile(name, epoch); err != nil {
			return nil, err
		} else if ok {
			if !hmac.Equal(ekcOf(key, st.Fleet, name, epoch), ekc) {
				return nil, reason.New(reason.LeafInvalid)
			}
			lg.keys[epoch] = key
		}
		lg.epoch, lg.ekc[epoch], lg.ekf[epoch] = epoch, ekc, ekf
		lg.opened[idx] = true // an epoch leaf hides nothing
	} else {
		if hasEKF || !hasSalt || !hasKC || !hasCT || lg.epoch == 0 || epoch != lg.epoch {
			return nil, reason.New(reason.LeafInvalid)
		}
		lk, haveLK := st.LeafKeys[name+"/"+strconv.FormatInt(idx, 10)]
		if key, ok := lg.keys[epoch]; ok || haveLK {
			if !haveLK {
				lk = LeafKey(key, b64(v, "salt"), st.Fleet, name, epoch, idx)
			}
			if rec, err = st.open(stored, v, lk, name, idx); err != nil {
				return nil, err
			}
			if (rec.Kind == "bundle_apply") != hasState {
				return nil, reason.New(reason.LeafInvalid)
			}
			lg.opened[idx] = true
			if name == "ctl" && rec.Kind == "evidence_read" {
				if st.ctlReads == nil {
					st.ctlReads = map[int64][2]string{}
				}
				st.ctlReads[idx] = [2]string{str(rec.V, "request_id"), Digest(b64(rec.V, "receipt"))}
			}
		}
	}
	lg.Leaves = append(lg.Leaves, stored)
	return rec, nil
}

func (st *LeafState) log(name string) *LeafLog {
	if st.Logs == nil {
		st.Logs = map[string]*LeafLog{}
	}
	lg, ok := st.Logs[name]
	if !ok {
		lg = &LeafLog{}
		st.Logs[name] = lg
	}
	if lg.ekc == nil {
		lg.ekc, lg.ekf, lg.keys = map[int64][]byte{}, map[int64][]byte{}, map[int64][]byte{}
		lg.opened, lg.open = map[int64]bool{}, map[int64]bool{}
	}
	return lg
}

// openKeyFile opens <log>/epoch-<epoch>.key.json with the audit key. ok is false when the key is not held or the
// file is gone; a file that does not open under this log and epoch is leaf_invalid.
func (st *LeafState) openKeyFile(name string, epoch int64) ([]byte, bool, error) {
	file, present := st.KeyFiles[name+"/"+strconv.FormatInt(epoch, 10)]
	if st.Audit == nil || !present {
		return nil, false, nil
	}
	key, err := openKeyFile(st.Audit, st.Fleet, name, epoch, file)
	return key, err == nil, err
}

// OpenKeyFile opens one key file with the audit key and checks it against the commitment of the epoch leaf this
// state verified: the opener opens an epoch only when a read's range needs it (SPEC-opener.md section 4, step 6).
// An epoch whose leaf the state has not seen is leaf_missing; a file that does not open or commit is leaf_invalid.
func (st *LeafState) OpenKeyFile(audit hpke.PrivateKey, log string, epoch int64, file []byte) ([]byte, error) {
	lg := st.Logs[log]
	if lg == nil || lg.ekc[epoch] == nil {
		return nil, reason.New(reason.LeafMissing)
	}
	if !KeyFileMatches(file, lg.ekf[epoch]) {
		return nil, reason.New(reason.LeafInvalid)
	}
	key, err := openKeyFile(audit, st.Fleet, log, epoch, file)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(ekcOf(key, st.Fleet, log, epoch), lg.ekc[epoch]) {
		return nil, reason.New(reason.LeafInvalid)
	}
	return key, nil
}

func openKeyFile(audit hpke.PrivateKey, fleet, name string, epoch int64, file []byte) ([]byte, error) {
	bad := reason.New(reason.LeafInvalid)
	v, err := payloadSteps(file, TypEpochKey, keyFileCap, keyFileSchema(auditKEMName(audit)))
	if err != nil || str(v, "fleet") != fleet || str(v, "log") != name || num(v, "epoch") != epoch {
		return nil, bad
	}
	key, err := hpke.Open(audit, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(epochInfo(fleet, name, epoch)),
		append(b64(v, "enc"), b64(v, "ct")...))
	if err != nil || len(key) != 32 {
		return nil, bad
	}
	return key, nil
}

func epochInfo(fleet, log string, epoch int64) string {
	return "jumpcheck-epoch-v1:" + fleet + ":" + log + ":" + strconv.FormatInt(epoch, 10)
}

func ekcOf(key []byte, fleet, log string, epoch int64) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("jumpcheck-epoch-kc-v1:" + fleet + ":" + log + ":" + strconv.FormatInt(epoch, 10)))
	return m.Sum(nil)
}

// LeafKey is HKDF-SHA256(epoch key, salt, jumpcheck-leaf-v1:<fleet>:<log>:<epoch>:<idx>).
func LeafKey(epochKey, salt []byte, fleet, log string, epoch, idx int64) []byte {
	k, err := hkdf.Key(sha256.New, epochKey, salt, "jumpcheck-leaf-v1:"+fleet+":"+log+":"+
		strconv.FormatInt(epoch, 10)+":"+strconv.FormatInt(idx, 10), 32)
	if err != nil {
		panic(err) // 32 bytes from SHA-256 cannot fail
	}
	return k
}

// KeyCommitment is HMAC-SHA-256(leaf key, jumpcheck-leaf-kc-v1).
func KeyCommitment(leafKey []byte) []byte {
	m := hmac.New(sha256.New, leafKey)
	m.Write([]byte("jumpcheck-leaf-kc-v1"))
	return m.Sum(nil)
}

// EpochCommitment is the ekc of an epoch leaf.
func EpochCommitment(epochKey []byte, fleet, log string, epoch int64) []byte {
	return ekcOf(epochKey, fleet, log, epoch)
}

// LeafNonce is idx as a 12-byte big-endian integer.
func LeafNonce(idx int64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], uint64(idx))
	return n
}

// LeafAAD is the stored leaf with the base64 text of ct removed.
func LeafAAD(stored []byte) []byte {
	i := bytes.Index(stored, []byte(`"ct":"`))
	if i < 0 {
		return nil
	}
	j := bytes.IndexByte(stored[i+6:], '"')
	if j < 0 {
		return nil
	}
	out := append([]byte{}, stored[:i+6]...)
	return append(out, stored[i+6+j:]...)
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

// SealRecord is the producer side: ct for a record at idx under the leaf key, over the AAD of the stored leaf.
func SealRecord(leafKey []byte, idx int64, record, aad []byte) []byte {
	return gcm(leafKey).Seal(nil, LeafNonce(idx), record, aad)
}

func (st *LeafState) open(stored []byte, v *jcss.Value, lk []byte, log string, idx int64) (*Record, error) {
	bad := reason.New(reason.LeafInvalid)
	if !hmac.Equal(KeyCommitment(lk), b64(v, "kc")) {
		return nil, bad
	}
	pt, err := gcm(lk).Open(nil, LeafNonce(idx), b64(v, "ct"), LeafAAD(stored))
	if err != nil {
		return nil, bad
	}
	rec, err := st.record(pt, log, idx)
	if err != nil {
		return nil, err
	}
	if rec.Kind == "bundle_apply" {
		s, _ := v.Get("state")
		if num(rec.V, "serial") != num(s, "bundle_serial") || str(rec.V, "digest") != str(s, "bundle_digest") ||
			num(rec.V, "manifest_serial") != num(s, "manifest_serial") ||
			num(rec.V, "topology_serial") != num(s, "topology_serial") {
			return nil, bad
		}
	}
	return rec, nil
}

func codeV(v *jcss.Value) error {
	if v.Kind != jcss.String {
		return invalid()
	}
	for _, c := range reason.All {
		if c == v.Str {
			return nil
		}
	}
	return invalid()
}

var certAlgs = []string{CertEd25519, CertSKEd25519, "ecdsa-sha2-nistp256-cert-v01@openssh.com"}

// recordSchemas is section 10.3: the members of each kind and the log it belongs in. Every record also has v, kind
// and t; the connection kinds carry sid (listed per kind).
func recordSchemas() map[string]struct {
	log string
	s   schema
} {
	sid := field{"sid", true, sidV}
	sidOpt := field{"sid", false, sidV}
	sigEntry := objV(schema{{"t", true, enumV("sshsig")}, {"sig", true, b64V(512, 0)}})
	id := idV()
	const node, ctl, opn, bst = "node", "ctl", "opener", "bastion"
	detail := func(v *jcss.Value) error {
		if v.Kind != jcss.Object || len(v.Obj) > 8 {
			return invalid()
		}
		for _, m := range v.Obj {
			if m.Val.Kind != jcss.Number && (m.Val.Kind != jcss.String || idV()(&m.Val) != nil) {
				return invalid()
			}
		}
		return nil
	}
	facts := func(v *jcss.Value) error { // the re-parse decides the content; this bounds the shape
		if v.Kind != jcss.Object || len(v.Obj) > 12 {
			return invalid()
		}
		for _, m := range v.Obj {
			if m.Val.Kind != jcss.Number && m.Val.Kind != jcss.String && m.Val.Kind != jcss.Bool {
				return invalid()
			}
		}
		return nil
	}
	uint := uintIn(0, jcss.MaxInt)
	return map[string]struct {
		log string
		s   schema
	}{
		"auth_ok": {node, schema{sid, {"user_raw", true, b64V(64, 0)}, {"alg", true, enumV(certAlgs...)},
			{"cert", true, b64V(certMax, 0)}, {"user_sig", true, b64V(256, 0)}, {"host_sig", true, b64V(256, 0)}, {"host_key", true, b64V(512, 0)},
			{"key_fp", true, fpV()}, {"ca_fp", true, fpV()}, {"serial", true, uintIn(0, jcss.MaxInt)},
			{"principal", true, strV(jcss.DefaultStr, principalOrFederated)}, {"pred", true, idOr("client")},
			{"src", false, addressV}, {"client_version", false, b64V(64, 0)},
			{"kex", false, enumV("mlkem768x25519-sha256", "curve25519-sha256")}, // H12; required in draft 7
			// H15: an arrival on a front listener: via front, the front's local id, the address it claimed (no authority)
			{"via", false, enumV("front")}, {"front", false, idV()}, {"src_claimed", false, addressV},
			// H16: the previous node's hop statement and that node, together or not at all
			{"hop", false, b64V(HopCap, 0)}, {"pred_node", false, idV()},
			// J12: members a worker process reported rather than the monitor observed
			{"worker_reported", false, setV(1, 2, enumV("client_version", "kex"))}}},
		"ticket_use": {node, schema{sid, {"ticket_id", true, strV(jcss.DefaultStr, reTicketID.MatchString)},
			{"seg", true, uintIn(0, 1)}, {"holder_key_fp", true, fpV()}, {"scope", true, enumV("view", "control")},
			{"origin", true, enumV("native", "browser")}, {"ok", true, boolV}, {"reason", false, codeV},
			{"approvers", true, setV(0, 8, id)}}},
		"open_ok": {node, schema{sid, {"ch", true, uintIn(0, jcss.MaxInt)}, {"rule", true, id},
			{"rule_kind", true, enumV(ruleKinds...)}, {"target", true, targetV},
			{"ticket_id", false, strV(jcss.DefaultStr, reTicketID.MatchString)}, {"scope", true, enumV("view", "control")},
			{"origin", true, enumV("native", "browser")}, {"view_enforced", false, boolV}}},
		"open_refused": {node, schema{sid, {"reason", true, codeV}, {"target_raw", true, b64V(128, 0)},
			{"rule", false, id}}},
		"close": {node, schema{sid, {"ch", true, uintIn(0, jcss.MaxInt)},
			{"reason", true, enumV("client", "target", "cert_expired", "ticket_expired", "deny_listed",
				"bundle_change", "bundle_expired", "idle", "audit_full", "shutdown", "break_glass_window",
				"view_violation", "worker_exit")},
			{"bytes_in", true, uintIn(0, jcss.MaxInt)}, {"bytes_out", true, uintIn(0, jcss.MaxInt)},
			{"dur_ms", true, uintIn(0, jcss.MaxInt)},
			{"worker_reported", false, boolV}}}, // J12: the reason came from the worker process
		"suppressed": {node, schema{{"reason", true, codeV}, {"count", true, uintIn(0, jcss.MaxInt)},
			{"from", true, timeV()}, {"to", true, timeV()}, sidOpt}},
		"bundle_apply": {node, schema{{"serial", true, serialV()}, {"digest", true, digestV()},
			{"policy_hash", true, digestV()}, {"manifest_serial", true, serialV()}, {"topology_serial", true, serialV()},
			{"prev_serial", true, uintIn(0, jcss.MaxInt)}, {"ok", true, boolV}, {"reason", false, codeV},
			// Draft 7 (C-D8, PA-16): the approval ratchet after the load, for jumpcheck-verify to match each grant served
			// to an approval and compare deny_hw with the owner's ledger.
			{"approval_seq", false, uintIn(0, jcss.MaxInt)}, {"grant", false, digestV()}, {"deny_hw", false, digestV()}}},
		"break_glass": {node, schema{sid, {"ca_fp", true, fpV()}, {"serial", true, uintIn(0, jcss.MaxInt)},
			{"key_fp", true, fpV()}, {"rule", true, id}, {"after_s", true, uintIn(0, jcss.MaxInt)}}},
		"node_event": {node, schema{{"event", true, enumV("start", "clock_regress", "time_reset", "listen_retry",
			"audit_low", "epoch", "unclosed")}, {"detail", true, detail}}},
		// J13: a bastion's own log lines, sealed by its adapter (section 10.9)
		"bastion_line": {bst, schema{{"source", true, enumV("openssh", "warpgate", "teleport")},
			{"level", true, enumV("verbose", "debug1", "info")},
			{"line", true, b64V(WarpgateLineCap, 0)}, {"boot", true, b64V(16, 16)}, {"seq", true, uint},
			{"seq_id", true, b64V(16, 16)}, {"src_t", true, timeV()}, {"pid", true, uint},
			{"exe", true, strV(255, nil)}, {"uid", true, uint},
			{"event", true, enumV("login", "child", "forward_refused", "forward_request", "forward_ok",
				"transferred", "close", "unparsed", "target_start", "target_end", "exec", "shell", "remote_forward",
				"target_refused", "admin_change", "session_start", "session_join", "session_leave", "session_end",
				"session_data", "forward_local", "forward_remote", "forward_denied", "forward_failed", "sftp",
				"web_login", "cert_issued", "audit_lost")}, {"facts", true, facts}}},
		"bastion_config": {bst, schema{{"source", true, enumV("openssh", "warpgate", "teleport")},
			{"version", true, strV(64, nil)},
			// Teleport only (red team T1, T2, T10): what the host's log covers and whether src is the client's claim.
			{"services", false, setV(1, 8, enumV("auth", "proxy", "ssh", "kube", "db", "app", "windows_desktop",
				"discovery"))}, {"host_uuid", false, strV(36, reUUID.MatchString)},
			{"recording_mode", false, enumV("node", "node-sync", "proxy", "proxy-sync", "off", "unknown")},
			{"proxy_protocol", false, enumV("on", "off", "unspecified")},
			{"config", true, b64V(32768, 0)}, {"digest", true, digestV()},
			{"allows", true, setV(0, 8, enumV("shell", "tty", "remote_forward", "streamlocal", "tunnel", "x11",
				"agent", "subsystem"))}, {"permit_open", true, boolV},
			{"journal", true, objV(schema{{"rate_interval_s", true, uint}, {"rate_burst", true, uint},
				{"retention_s", true, uint}})}}},
		"adapter_event": {bst, schema{{"event", true, enumV("start", "reload", "gap", "suppressed", "preauth", "low_level",
			"split", "duplicate", "uid_conflict", "audit_cut", "level_gap")},
			{"detail", true, detail}}},
		"evidence_read": {ctl, schema{{"request_id", true, strV(jcss.DefaultStr, reTicketID.MatchString)},
			{"principal", true, strV(jcss.DefaultStr, rePrinc.MatchString)}, {"receipt", true, b64V(ReceiptEnvCap, 0)},
			{"reader", true, objV(schema{{"iss", true, b64V(255, 0)}, {"sub", true, b64V(255, 0)}})},
			{"tier", true, enumV("t1", "t2")}, {"surface", true, enumV("api", "export", "report", "mcp", "config")},
			{"query_hash", true, digestV()}, {"export_id", false, idV()},
			{"logs", true, setV(1, 64, sealedLogV)}, {"from_idx", true, uintIn(0, jcss.MaxInt)},
			{"to_idx", false, uintIn(0, jcss.MaxInt)}, {"reason", false, b64V(256, 0)}, {"second", false, id},
			{"second_approval", false, b64V(ReadApprovalEnvCap, 0)}}}, // draft 8 J2
		"export": {ctl, schema{{"export_id", true, id}, {"sink", true, id},
			{"format", true, enumV("ocsf-jsonl", "rfc5425", "auditor-bundle", "access-jsonl")},
			{"logs", true, setV(1, 64, sealedLogV)}, {"from_idx", true, uintIn(0, jcss.MaxInt)},
			{"to_idx", true, uintIn(0, jcss.MaxInt)}, {"records", true, uintIn(0, jcss.MaxInt)},
			{"digest", true, digestV()}, {"config_request", false, strV(jcss.DefaultStr, reTicketID.MatchString)}}},
		"approval": {ctl, schema{{"ticket_id", true, strV(jcss.DefaultStr, reTicketID.MatchString)},
			{"seg", true, uintIn(0, 1)}, {"request_id", false, strV(jcss.DefaultStr, reTicketID.MatchString)},
			{"approver", true, id}, {"type", true, enumV("fido", "keyclerk", "agent")},
			{"principal", true, strV(jcss.DefaultStr, principalOrFederated)}, {"rule", true, id},
			{"decision", true, enumV("approve", "deny")}, {"payload_digest", true, digestV()},
			{"reason_ref", false, strV(jcss.DefaultStr, reChangeRef.MatchString)},
			{"payload", false, b64V(SegmentCap, 0)}, {"sig", false, sigEntry}}},
		"opening": {opn, schema{{"purpose", true, enumV("read", "detect", "export")},
			{"request_id", false, strV(jcss.DefaultStr, reTicketID.MatchString)}, {"receipt", false, digestV()},
			{"ctl_idx", false, uintIn(0, jcss.MaxInt)}, {"logs", true, setV(1, 64, sealedLogV)},
			{"from_idx", true, uintIn(0, jcss.MaxInt)}, {"to_idx", true, uintIn(0, jcss.MaxInt)}}},
		"answer": {opn, schema{{"opening", true, uintIn(0, jcss.MaxInt)}, {"answer", true, digestV()},
			{"size", true, uintIn(0, AnswerMax)}, {"leaves", true, uintIn(0, jcss.MaxInt)}}},
	}
}

// idOr is an id, or the one reserved word this member may also hold (section 2 reserves ctl and client).
func idOr(word string) checker {
	return func(v *jcss.Value) error {
		if v.Kind == jcss.String && v.Str == word {
			return nil
		}
		return idV()(v)
	}
}

// sidV is a session id: b64 of exactly 32 or 64 bytes (section 2).
func sidV(v *jcss.Value) error {
	if v.Kind != jcss.String {
		return invalid()
	}
	b, err := jcss.DecodeB64(v.Str, 64)
	if err != nil {
		return err
	}
	if len(b) != 32 && len(b) != 64 {
		return invalid()
	}
	return nil
}

// record opens the plaintext: JCS-S within the record cap, then recordValue.
func (st *LeafState) record(pt []byte, log string, idx int64) (*Record, error) {
	if len(pt) > RecordCap {
		return nil, reason.New(reason.SizeExceeded)
	}
	v, err := jcss.Parse(pt, jcss.Options{MaxBytes: RecordCap})
	if err != nil {
		return nil, asLeaf(err)
	}
	return st.recordValue(v, log, idx)
}

// logClass is the class of log a record kind belongs in: node, ctl, opener or bastion.
func logClass(log string) string {
	switch {
	case log == "ctl":
		return "ctl"
	case OpenerID(log):
		return "opener"
	case BastionID(log):
		return "bastion"
	}
	return "node"
}

// recordValue checks a record: kind and log, members, then the per-kind evidence.
func (st *LeafState) recordValue(v *jcss.Value, log string, idx int64) (*Record, error) {
	var err error
	kind := str(v, "kind")
	ks, ok := recordSchemas()[kind]
	if !ok || ks.log != logClass(log) {
		return nil, reason.New(reason.LeafInvalid)
	}
	full := append(schema{{"v", true, uintIn(1, 1)}, {"kind", true, strV(jcss.DefaultStr, nil)}, {"t", true, timeV()}},
		ks.s...)
	if err := full.members(v); err != nil {
		return nil, asLeaf(err)
	}
	rec := &Record{Kind: kind, V: v}
	if logClass(log) == "bastion" {
		lg := st.log(log)
		after := lg.afterConfig
		lg.afterConfig = kind == "bastion_config"
		switch kind {
		case "bastion_config":
			if Digest(b64(v, "config")) != str(v, "digest") {
				return nil, reason.New(reason.LeafInvalid)
			}
			if src := str(v, "source"); lg.bastionSource != "" && src != lg.bastionSource {
				return nil, reason.New(reason.LeafInvalid) // one bastion log, one bastion kind
			}
			n := 0
			for _, k := range []string{"services", "host_uuid", "recording_mode", "proxy_protocol"} {
				if _, ok := v.Get(k); ok {
					n++
				}
			}
			if tp := str(v, "source") == "teleport"; (tp && n != 4) || (!tp && n != 0) {
				return nil, reason.New(reason.LeafInvalid) // Teleport's coverage members, all and only for Teleport
			}
			lg.bastionConfig, lg.bastionSource = true, str(v, "source")
		case "bastion_line":
			err = st.bastionLine(v, log)
		case "adapter_event":
			if ev := str(v, "event"); (ev == "start" || ev == "reload") && !after && !st.alone {
				err = reason.New(reason.LeafInvalid) // start and reload follow the configuration they read
			}
		}
		if err != nil {
			return nil, err
		}
		return rec, nil
	}
	switch kind {
	case "approval":
		err = st.approvalEvidence(v)
	case "evidence_read":
		err = st.readEvidence(v)
	case "auth_ok":
		if err = st.sidOnce(str(v, "sid")); err == nil {
			err = st.authEvidence(v, log)
		}
	case "bundle_apply", "ticket_use":
		ok, _ := v.Get("ok")
		if _, has := v.Get("reason"); has == ok.Bool {
			err = reason.New(reason.LeafInvalid)
		}
	case "opening":
		err = st.opening(v, log, idx)
	case "answer":
		lg := st.log(log)
		o := num(v, "opening")
		if !lg.open[o] {
			return nil, reason.New(reason.LeafInvalid) // no earlier opening, or one already answered
		}
		delete(lg.open, o)
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// readEvidence repeats the controller's receipt checks (section 10.6) on an evidence_read record: the record's t is
// now, its members are the request and the offer, and its request ids already in the ctl log are the receipted set.
func (st *LeafState) readEvidence(v *jcss.Value) error {
	if st.reads == nil {
		st.reads = map[string]bool{}
	}
	id := str(v, "request_id")
	if st.Readers == nil {
		if st.reads[id] {
			return reason.New(reason.ReceiptReplay)
		}
		st.reads[id] = true
		return nil
	}
	off := &Offer{RequestID: id, Reader: str(v, "principal"), Tier: str(v, "tier"), Surface: str(v, "surface"),
		Query: str(v, "query_hash"), ExportID: str(v, "export_id"),
		FromIdx: num(v, "from_idx"), ToIdx: -1, Reason: b64(v, "reason")}
	if _, ok := v.Get("to_idx"); ok {
		off.ToIdx = num(v, "to_idx")
	}
	if l, ok := v.Get("logs"); ok {
		for _, x := range l.Arr {
			off.Logs = append(off.Logs, x.Str)
		}
	}
	rs := &ReceiptState{Fleet: st.Fleet, Now: num(v, "t"), Skew: auditorSkew, Readers: st.Readers,
		Offers: map[string]*Offer{id: off}, Receipts: st.reads}
	rc, err := VerifyReceipt(rs, b64(v, "receipt"))
	if err != nil {
		return err
	}
	if err := st.readApproval(v, num(rc.V, "time")); err != nil {
		return err
	}
	st.reads[id] = true
	return nil
}

// readApproval checks the second person of a read (SPEC-formats 10.6.1): second and second_approval come together,
// a t2 record must carry them, and the approval verifies under the manifest in force at the record's t.
func (st *LeafState) readApproval(v *jcss.Value, receiptTime int64) error {
	_, hasSecond := v.Get("second")
	_, hasApproval := v.Get("second_approval")
	switch {
	case hasSecond != hasApproval:
		return reason.New(reason.LeafInvalid)
	case !hasSecond && str(v, "tier") == "t2":
		if m := st.manifestAt(num(v, "t")); m != nil && m.ReadApprovalWaived() {
			return nil // the manifest in force waives the second person
		}
		return reason.New(reason.ReadSecondApprover)
	case !hasSecond:
		return nil
	}
	m := st.manifestAt(num(v, "t"))
	if m == nil {
		return reason.New(reason.ReadSecondApprover)
	}
	return VerifyReadApproval(m, b64(v, "second_approval"), ReadRef{Fleet: st.Fleet, RequestID: str(v, "request_id"),
		Query: str(v, "query_hash"), Reader: str(v, "principal"), Second: str(v, "second"),
		ReceiptTime: receiptTime, Skew: auditorSkew})
}

// manifestAt is the newest accepted manifest issued at or before t (plus skew), else the newest one held.
func (st *LeafState) manifestAt(t int64) *Manifest {
	var m *Manifest
	for _, h := range st.History {
		if num(h.V, "issued") <= t+auditorSkew {
			m = h
		}
	}
	if m == nil {
		m = st.Manifest
	}
	return m
}

// opening checks an opener's opening record (section 10.3): a read or export names its receipt and the ctl leaf that
// carries it, a detection names neither; when the verifier holds that ctl leaf open, it must be the evidence_read
// with this request id and receipt (opening_unlogged otherwise, section 10.4).
func (st *LeafState) opening(v *jcss.Value, log string, idx int64) error {
	_, hasID := v.Get("request_id")
	_, hasRcpt := v.Get("receipt")
	_, hasCtl := v.Get("ctl_idx")
	detect := str(v, "purpose") == "detect"
	if hasID == detect || hasRcpt == detect || hasCtl == detect || num(v, "to_idx") < num(v, "from_idx") {
		return reason.New(reason.LeafInvalid)
	}
	st.log(log).open[idx] = true
	if detect {
		return nil
	}
	ci := num(v, "ctl_idx")
	if ctl := st.Logs["ctl"]; ctl != nil && ctl.opened[ci] {
		if r, ok := st.ctlReads[ci]; !ok || r[0] != str(v, "request_id") || r[1] != str(v, "receipt") {
			return reason.New(reason.OpeningUnlogged)
		}
	}
	return nil
}

func (st *LeafState) sidOnce(sid string) error {
	if st.sids == nil {
		st.sids = map[string]bool{}
	}
	if st.sids[sid] {
		return reason.New(reason.LeafEvidenceInvalid) // SF-3: one sid, one auth_ok, across every log of the fleet
	}
	st.sids[sid] = true
	return nil
}

// authEvidence is V2: the host key is the one the topology pins for this node and signed the session id; the
// record's summary members equal the certificate's; and the certificate, the user's signature and the ticket pass
// sections 13.1 and 6.1 again at the record's time, on a copy of the node state (no session or replay state).
func (st *LeafState) authEvidence(v *jcss.Value, log string) error {
	nc := st.Nodes[log]
	if nc == nil {
		return nil
	}
	bad := reason.New(reason.LeafEvidenceInvalid)
	sid := b64(v, "sid")
	hk, err := ssh.ParsePublicKey(b64(v, "host_key"))
	if err != nil {
		return bad
	}
	topo, _ := nc.StoredTopology()
	pinned := false
	if topo != nil {
		for _, m := range topo.Members {
			pinned = pinned || (m.Node == log && m.HostKey == Fingerprint(hk.Marshal()))
		}
	}
	if !pinned {
		return bad
	}
	signed, err := AuthOKSigned(v.Any().(jcss.Obj)) // N10: the host key signs the record, not the session id
	if err != nil {
		return bad
	}
	if _, err := sshsig.Verify(b64(v, "host_sig"), signed, NSAuthOK, []ssh.PublicKey{hk}, sshsig.Options{}); err != nil {
		return bad
	}
	certB := b64(v, "cert")
	b := nc.Node.Bundle
	c, err := ParseCert(certB, b != nil && b.browserNode())
	if err != nil || c.KeyFP() != str(v, "key_fp") || c.CAFP() != str(v, "ca_fp") || int64(c.Serial) != num(v, "serial") ||
		len(c.Principals) != 1 || c.Principals[0] != str(v, "principal") || c.Type != str(v, "alg") {
		return bad
	}
	node := *nc
	node.Now = num(v, "t")
	node.Node = NodeState{Bundle: b, Known: nc.Node.Known, SIDs: map[string]bool{}, Spent: map[string]bool{}}
	src := ""
	if s, ok := v.Get("src"); ok {
		src = s.Str
	}
	via, front := v.Get("via")
	if front && (src != "" || via.Str != "front") { // H15: a front arrival has no src that could carry authority
		return bad
	}
	hop := b64(v, "hop")
	if _, ok := v.Get("pred_node"); ok != (len(hop) > 0) {
		return bad
	}
	if Auth(&node, AuthRequest{Cert: certB, SID: sid, UserSig: b64(v, "user_sig"), Source: src,
		User: string(b64(v, "user_raw")), Front: front, Hop: hop, Nonce: HopNonce(hop)}) != nil {
		return bad
	}
	if len(hop) > 0 && node.Node.Session != nil && node.Node.Session.PredNode != str(v, "pred_node") {
		return bad
	}
	return nil
}

// approvalEvidence: an approve carries the payload and the approver's signature entry, which must verify under that
// approver's manifest key; a deny carries neither (and only a deny carries reason_ref).
func (st *LeafState) approvalEvidence(v *jcss.Value) error {
	_, hasP := v.Get("payload")
	sig, hasS := v.Get("sig")
	_, hasRef := v.Get("reason_ref")
	if str(v, "decision") == "deny" {
		if hasP || hasS {
			return reason.New(reason.LeafInvalid)
		}
		return nil
	}
	if !hasP || !hasS || hasRef {
		return reason.New(reason.LeafInvalid)
	}
	payload := b64(v, "payload")
	bad := reason.New(reason.LeafEvidenceInvalid)
	if Digest(payload) != str(v, "payload_digest") || str(v, "type") != "fido" {
		return bad
	}
	if st.Manifest == nil {
		return nil // OpenLeaf: a leaf opened alone; the signature needs the manifest and is not checked
	}
	var keys []ssh.PublicKey
	apps, _ := st.Manifest.V.Get("approvers")
	for i := range apps.Arr {
		if str(&apps.Arr[i], "id") == str(v, "approver") {
			if k, err := ParseKey(str(&apps.Arr[i], "key")); err == nil {
				keys = append(keys, k.Pub)
			}
		}
	}
	if _, err := sshsig.Verify(b64(sig, "sig"), payload, NSTicket, keys, sshsig.Options{}); err != nil {
		return bad
	}
	return nil
}

// LeafProof is the args.proof of op verify (generator reading 42).
type LeafProof struct {
	Index, Size uint64
	Path        []merkle.Hash
	Root        merkle.Hash
	LeafHash    merkle.Hash
}

// VerifyLeafProof: the stored bytes must hash to the listed leaf hash (leaf_hash_mismatch, O4), and that hash must
// sit at the index under the head (inclusion_invalid, V4).
func VerifyLeafProof(stored []byte, p LeafProof) error {
	if merkle.LeafHash(stored) != p.LeafHash {
		return reason.New(reason.LeafHashMismatch)
	}
	if merkle.VerifyInclusion(p.Index, p.Size, p.LeafHash, p.Path, p.Root) != nil {
		return reason.New(reason.InclusionInvalid)
	}
	return nil
}

// ProduceLeaf is the producer of a sealed leaf without state (section 10.1): the canonical stored bytes for record at
// idx, under the leaf key derived from epochKey and salt.
func ProduceLeaf(fleet, log string, epoch, idx int64, epochKey, salt, record []byte) []byte {
	lk := LeafKey(epochKey, salt, fleet, log, epoch, idx)
	enc := base64.StdEncoding.EncodeToString
	head := `{"ct":"`
	tail := `","epoch":` + strconv.FormatInt(epoch, 10) + `,"fleet":"` + fleet + `","idx":` + strconv.FormatInt(idx, 10) +
		`,"kc":"` + enc(KeyCommitment(lk)) + `","log":"` + log + `","salt":"` + enc(salt) + `","typ":"` + TypLeaf + `","v":1}`
	ct := SealRecord(lk, idx, record, []byte(head+tail))
	return []byte(head + enc(ct) + tail)
}

// EpochKey returns the opened epoch key of a log's epoch, or nil when it was not opened.
func (st *LeafState) EpochKey(log string, epoch int64) []byte {
	if lg := st.Logs[log]; lg != nil {
		return lg.keys[epoch]
	}
	return nil
}

// OpenRead opens one stored, sealed leaf with its leaf key and checks the record as op append would, the receipt of
// an evidence_read against readers included: the opener's step 3 (SPEC-opener.md section 4).
func OpenRead(fleet string, readers []*Holder, manifests []*Manifest, stored, leafKey []byte) (log string, idx int64, rec *Record, err error) {
	v, err := payloadSteps(stored, TypLeaf, LeafCap, leafSchema())
	if err != nil {
		return "", 0, nil, asLeaf(err)
	}
	if str(v, "fleet") != fleet {
		return "", 0, nil, reason.New(reason.WrongFleet)
	}
	_, hasSalt := v.Get("salt")
	_, hasKC := v.Get("kc")
	_, hasCT := v.Get("ct")
	if !hasSalt || !hasKC || !hasCT {
		return "", 0, nil, reason.New(reason.LeafInvalid)
	}
	log, idx = str(v, "log"), num(v, "idx")
	st := &LeafState{Fleet: fleet, Readers: readers, History: manifests, alone: true} // manifests: for read approvals (10.6.1)
	if len(manifests) > 0 {
		st.Manifest = manifests[len(manifests)-1]
	}
	rec, err = st.open(stored, v, leafKey, log, idx)
	return log, idx, rec, err
}

// CheckLeaf checks a stored node leaf as a controller without the audit key can (SPEC-formats 8, J9): its size, the
// leaf schema of section 10.1, its fleet, log and position, and an epoch on every leaf. It returns the leaf's epoch
// and, for the epoch leaf that opens it, the digest of its key file (ekf).
func CheckLeaf(stored []byte, fleet, log string, idx uint64) (epoch int64, ekf []byte, err error) {
	if len(stored) > LeafCap {
		return 0, nil, reason.New(reason.SizeExceeded)
	}
	v, err := payloadSteps(stored, TypLeaf, LeafCap, leafSchema())
	if err != nil {
		return 0, nil, asLeaf(err)
	}
	if str(v, "fleet") != fleet {
		return 0, nil, reason.New(reason.WrongFleet)
	}
	_, hasRec := v.Get("rec")
	_, isEpoch := v.Get("ekc")
	_, hasEKF := v.Get("ekf")
	epoch = num(v, "epoch")
	if str(v, "log") != log || num(v, "idx") != int64(idx) || hasRec || epoch < 1 || isEpoch != hasEKF {
		return 0, nil, reason.New(reason.LeafInvalid)
	}
	if isEpoch {
		ekf = b64(v, "ekf")
	}
	return epoch, ekf, nil
}

// KeyFileMatches: the key file is the one an epoch leaf's ekf names, SHA-256 of its exact bytes (section 10.1, J10).
func KeyFileMatches(file, ekf []byte) bool {
	h := sha256.Sum256(file)
	return len(ekf) == sha256.Size && hmac.Equal(h[:], ekf)
}

// CheckKeyFile checks an epoch key file's form (section 10.1) for an audit KEM, a log and an epoch, without opening
// it: its enc is the size that KEM encapsulates to (J11).
func CheckKeyFile(file []byte, kem, fleet, log string, epoch int64) error {
	v, err := payloadSteps(file, TypEpochKey, keyFileCap, keyFileSchema(kem))
	if err != nil || str(v, "fleet") != fleet || str(v, "log") != log || num(v, "epoch") != epoch {
		return reason.New(reason.LeafInvalid)
	}
	return nil
}
