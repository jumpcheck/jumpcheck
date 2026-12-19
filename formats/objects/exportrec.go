package objects

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// The export record (SPEC-formats 14) and mapping table 1 (section 14.1, J7): every outward OCSF record
// carries the `jumpcheck` member that ties it to its leaf.
const (
	TypExportRecord = "jumpcheck-export-v1"
	ExportRecordCap = 65536
	MapVersion      = 1
	OCSFVersion     = "1.10.0"
	OCSFExtName     = "jumpcheck"
	OCSFExtVersion  = "1.0.0"
	OCSFExtUID      = 999 // the registry's shared dev uid: map 1 is a pre-release table (section 14.1)
)

// extClass is the class uid of an extension class (section 14.1, inferred formula).
func extClass(category, n int64) int64 { return OCSFExtUID*100000 + category*1000 + n }

// TidHash is the ticket id hash of section 2: never the ticket id itself in an export.
func TidHash(fleet, ticketID string) string {
	s := sha256.Sum256([]byte("jumpcheck-tid-v1:" + fleet + ":" + ticketID))
	return "sha256:" + hex.EncodeToString(s[:])
}

// MapInput is one opened leaf and what the mapping needs besides it.
type MapInput struct {
	Fleet, Log     string
	Index          uint64
	Stored         []byte           // the stored leaf (for leaf_hash and bundle_digest's position)
	Rec            *jcss.Value      // the opened record
	Tier           string           // t1 or t2
	Salt           []byte           // the reader's salt (SPEC-opener 5); required at t1
	Checkpoint     ExportCheckpoint // a cosigned checkpoint that includes the leaf
	BundleDigest   string           // the newest state at or below Index, empty for ctl and opener logs
	LeafKey        []byte           // optional, t2 only: opens this one leaf
	ProductVersion string           // producer context, not compared
}

// ExportCheckpoint is the size and root an export record points at.
type ExportCheckpoint struct {
	Size uint64
	Root merkle.Hash
}

// rePseudoSession is the t1 form of a session id (SPEC-opener 5).
var rePseudoSession = regexp.MustCompile(`^sn1:[0-9a-f]{32}$`)

// MapLeaf builds the OCSF record of one leaf with mapping table 1. The producer and jumpcheck-verify both call it,
// so a by-value comparison means "the record is this table applied to that leaf".
func MapLeaf(in MapInput) (jcss.Obj, error) {
	if in.Tier != "t1" && in.Tier != "t2" {
		return nil, errors.New("export: tier must be t1 or t2")
	}
	if in.Tier == "t1" && (len(in.Salt) == 0 || in.LeafKey != nil) {
		return nil, errors.New("export: t1 needs the reader's salt and carries no leaf key")
	}
	r := in.Rec
	kind := str(r, "kind")
	t1 := in.Tier == "t1"
	mac := func(prefix, p string) string {
		m := hmac.New(sha256.New, in.Salt)
		m.Write([]byte(p))
		return prefix + hex.EncodeToString(m.Sum(nil)[:16])
	}
	person := func(p string) string {
		if t1 {
			return mac("pn1:", p)
		}
		return p
	}
	key := func(fp string) string {
		if t1 {
			return mac("kn1:", fp)
		}
		return fp
	}
	ticket := func(tid string) string {
		h := TidHash(in.Fleet, tid)
		if t1 {
			return mac("tn1:", h)
		}
		return h
	}
	session := func(sid string) string {
		if t1 {
			return mac("sn1:", "sid:"+in.Log+":"+sid)
		}
		return sid
	}
	has := func(n string) bool { _, ok := r.Get(n); return ok }
	ctx, raw := jcss.Obj{}, jcss.Obj{}
	o := jcss.Obj{}
	copyCtx := func(names ...string) {
		for _, n := range names {
			if v, ok := r.Get(n); ok {
				ctx[n] = valueOf(v)
			}
		}
	}
	rawT2 := func(names ...string) {
		for _, n := range names {
			if v, ok := r.Get(n); ok && !t1 {
				raw[n] = v.Str
			}
		}
	}
	var class, category, activity, severity int64 = 0, 0, 1, 1
	failed := has("ok") && !boolOf(r, "ok")
	switch kind {
	case "auth_ok":
		class, category = 3002, 3
		o["session"] = jcss.Obj{"uid": session(str(r, "sid"))}
		o["user"] = jcss.Obj{"name": person(str(r, "principal")), "credential_uid": key(str(r, "key_fp"))}
		if !t1 {
			o["certificate"] = jcss.Obj{"serial_number": strconv.FormatInt(num(r, "serial"), 10)}
			if has("src") {
				o["src_endpoint"] = endpoint(str(r, "src"))
			}
			copyCtx("ca_fp")
		}
		o["is_remote"] = true
		o["auth_protocol_id"], o["auth_protocol"] = 99, "SSH certificate"
		copyCtx("alg", "kex", "pred", "via", "front", "pred_node")
		rawT2("user_raw", "client_version", "src_claimed", "hop")
	case "ticket_use":
		class, category = 3003, 3
		if failed {
			severity = 2
		}
		o["session"] = jcss.Obj{"uid": session(str(r, "sid"))}
		o["user"] = jcss.Obj{"credential_uid": key(str(r, "holder_key_fp"))}
		o["privileges"] = []any{str(r, "scope")}
		ctx["tid_hash"] = ticket(str(r, "ticket_id"))
		copyCtx("seg", "origin")
		ctx["approvers"] = people(r, "approvers", person)
	case "open_ok":
		class, category = 4014, 4
		o["session"] = jcss.Obj{"uid": session(str(r, "sid"))}
		o["connection_info"] = jcss.Obj{"uid": strconv.FormatInt(num(r, "ch"), 10)}
		o["dst_endpoint"] = endpoint(str(r, "target"))
		o["tunnel_type_id"], o["tunnel_type"] = 99, "SSH direct-tcpip"
		copyCtx("rule", "rule_kind", "scope", "origin", "view_enforced")
		if has("ticket_id") {
			ctx["tid_hash"] = ticket(str(r, "ticket_id"))
		}
	case "open_refused":
		class, category, severity = 4014, 4, 2
		failed = true
		o["session"] = jcss.Obj{"uid": session(str(r, "sid"))}
		copyCtx("rule")
		rawT2("target_raw")
	case "close":
		class, category, activity = 4014, 4, 2
		o["session"] = jcss.Obj{"uid": session(str(r, "sid"))}
		o["connection_info"] = jcss.Obj{"uid": strconv.FormatInt(num(r, "ch"), 10)}
		o["traffic"] = jcss.Obj{"bytes_in": num(r, "bytes_in"), "bytes_out": num(r, "bytes_out")}
		o["duration"] = num(r, "dur_ms")
		o["status_detail"] = str(r, "reason")
	case "break_glass":
		class, category, severity = 2004, 2, 4
		o["finding_info"] = jcss.Obj{"uid": in.Log + ":" + strconv.FormatUint(in.Index, 10), "title": "break-glass session"}
		ctx["sid"] = session(str(r, "sid"))
		ctx["key_fp"] = key(str(r, "key_fp"))
		copyCtx("rule", "after_s")
		if !t1 {
			copyCtx("ca_fp", "serial")
		}
	case "suppressed":
		class, category, severity = extClass(1, 3), 1, 2
		o["count"] = num(r, "count")
		o["start_time"], o["end_time"] = num(r, "from")*1000, num(r, "to")*1000
		if has("sid") {
			o["session"] = jcss.Obj{"uid": session(str(r, "sid"))}
		}
	case "bundle_apply":
		class, category = extClass(1, 1), 1
		if failed {
			severity = 2
		}
		copyCtx("serial", "digest", "policy_hash", "manifest_serial", "topology_serial", "prev_serial",
			"approval_seq", "grant", "deny_hw")
	case "node_event":
		class, category = extClass(1, 2), 1
		activity = map[string]int64{"start": 1, "clock_regress": 2, "time_reset": 3, "listen_retry": 4,
			"audit_low": 5, "epoch": 6}[str(r, "event")]
		copyCtx("detail")
	case "approval":
		class, category = extClass(3, 1), 3
		if str(r, "decision") == "deny" {
			activity = 2
		}
		o["actor"] = jcss.Obj{"user": jcss.Obj{"uid": person(str(r, "approver"))}}
		o["user"] = jcss.Obj{"name": person(str(r, "principal"))}
		ctx["tid_hash"] = ticket(str(r, "ticket_id"))
		copyCtx("type", "seg", "rule", "request_id")
		if !t1 {
			copyCtx("payload_digest")
		}
	case "evidence_read":
		class, category = extClass(6, 1), 6
		o["actor"] = jcss.Obj{"user": jcss.Obj{"name": person(str(r, "principal"))}}
		copyCtx("tier", "surface", "logs", "from_idx", "to_idx", "request_id", "export_id")
		if has("second") {
			ctx["second"] = person(str(r, "second"))
		}
		if !t1 {
			copyCtx("query_hash")
			rd, _ := r.Get("reader")
			raw["reader"] = jcss.Obj{"iss": str(rd, "iss"), "sub": str(rd, "sub")}
		}
	case "export":
		class, category = extClass(6, 2), 6
		copyCtx("export_id", "sink", "format", "logs", "from_idx", "to_idx", "records", "digest", "config_request")
	case "opening", "answer":
		class, category = extClass(6, 3), 6
		if kind == "answer" {
			activity = 2
		}
		copyCtx("purpose", "request_id", "receipt", "ctl_idx", "logs", "from_idx", "to_idx", "opening", "answer",
			"size", "leaves")
	default:
		return nil, fmt.Errorf("export: no mapping for kind %q", kind)
	}
	o["class_uid"], o["category_uid"], o["activity_id"], o["severity_id"] = class, category, activity, severity
	o["type_uid"] = class*100 + activity
	o["time"] = num(r, "t") * 1000
	o["status_id"] = int64(1)
	if failed {
		o["status_id"] = int64(2)
	}
	if has("reason") && kind != "close" && kind != "evidence_read" {
		o["status_code"] = str(r, "reason")
	}
	o["metadata"] = jcss.Obj{"version": OCSFVersion, "uid": in.Log + ":" + strconv.FormatUint(in.Index, 10),
		"product":    jcss.Obj{"name": "Jumpcheck", "version": in.ProductVersion},
		"extensions": []any{jcss.Obj{"name": OCSFExtName, "uid": strconv.Itoa(OCSFExtUID), "version": OCSFExtVersion}}}
	if logClass(in.Log) == "node" {
		o["device"] = jcss.Obj{"uid": in.Log}
	}
	if len(ctx) > 0 {
		o["jumpcheck_ctx"] = ctx
	}
	if len(raw) > 0 {
		o["jumpcheck_raw"] = raw
	}
	ext := jcss.Obj{"v": 1, "typ": TypExportRecord, "fleet": in.Fleet, "log": in.Log, "leaf_index": int64(in.Index),
		"leaf_hash": base64.StdEncoding.EncodeToString(leafHash(in.Stored)),
		"checkpoint": jcss.Obj{"size": int64(in.Checkpoint.Size),
			"root": base64.StdEncoding.EncodeToString(in.Checkpoint.Root[:])},
		"map": MapVersion, "tier": in.Tier}
	if in.BundleDigest != "" {
		ext["bundle_digest"] = in.BundleDigest
	}
	if tid, ok := ctx["tid_hash"]; ok {
		ext["tid_hash"] = tid
	}
	if in.LeafKey != nil {
		ext["leaf_key"] = base64.StdEncoding.EncodeToString(in.LeafKey)
	}
	if kind == "break_glass" {
		o["jumpcheck_evidence"] = []any{ext}
	} else {
		o["jumpcheck"] = ext
	}
	return o, nil
}

func leafHash(stored []byte) []byte { h := merkle.LeafHash(stored); return h[:] }

func boolOf(v *jcss.Value, n string) bool { x, ok := v.Get(n); return ok && x.Bool }

// valueOf turns a parsed JCS-S value back into an encodable one (the record's own members, unchanged).
func valueOf(v *jcss.Value) any {
	switch v.Kind {
	case jcss.String:
		return v.Str
	case jcss.Number:
		return int64(v.Num)
	case jcss.Bool:
		return v.Bool
	case jcss.Array:
		a := make([]any, len(v.Arr))
		for i := range v.Arr {
			a[i] = valueOf(&v.Arr[i])
		}
		return a
	default:
		o := jcss.Obj{}
		for i := range v.Obj {
			o[v.Obj[i].Name] = valueOf(&v.Obj[i].Val)
		}
		return o
	}
}

func people(r *jcss.Value, n string, person func(string) string) []any {
	out := []any{}
	if v, ok := r.Get(n); ok {
		for _, e := range v.Arr {
			out = append(out, person(e.Str))
		}
	}
	return out
}

// endpoint splits a target or address into an OCSF network endpoint.
func endpoint(s string) jcss.Obj {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	e := jcss.Obj{}
	if net.ParseIP(host) != nil {
		e["ip"] = host
	} else {
		e["hostname"] = host
	}
	if p, err := strconv.ParseInt(port, 10, 64); err == nil {
		e["port"] = p
	}
	return e
}

// ExportVerdict is what jumpcheck-verify record proved for one record.
type ExportVerdict struct {
	Log     string
	Index   uint64
	Tier    string
	Kind    string // the leaf's kind, when opened
	Opened  bool   // the leaf's record was read (clear, or opened with the leaf key)
	ByValue bool   // the record was compared by value with the table applied to that record
}

// VerifyExportRecord checks one exported OCSF record against the logs held in st (section 14, 14.1). The record is
// read as JSON (a carrier may re-serialise it); the `jumpcheck` member is compared by value, never by bytes.
func VerifyExportRecord(st *LeafState, rec []byte) ([]ExportVerdict, error) {
	if len(rec) > ExportRecordCap {
		return nil, reason.New(reason.SizeExceeded)
	}
	top, err := parseJSONNoDup(rec)
	if err != nil {
		return nil, err
	}
	o, ok := top.(map[string]any)
	if !ok {
		return nil, reason.New(reason.EncInvalid)
	}
	var exts []any
	_, evidence := o["jumpcheck_evidence"]
	if e, ok := o["jumpcheck"]; ok {
		if _, dup := o["jumpcheck_evidence"]; dup {
			return nil, reason.New(reason.FieldInvalid)
		}
		exts = []any{e}
	} else if a, ok := o["jumpcheck_evidence"].([]any); ok && len(a) >= 1 && len(a) <= 8 {
		exts = a
	} else {
		return nil, reason.New(reason.FieldMissing)
	}
	var out []ExportVerdict
	for _, e := range exts {
		v, err := verifyExtension(st, o, e, len(exts) == 1, evidence)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func exportExtSchema() schema {
	return schema{
		{"log", true, logIDV},
		{"leaf_index", true, uintIn(0, jcss.MaxInt)},
		{"leaf_hash", true, b64V(32, 32)},
		{"checkpoint", true, objV(schema{{"size", true, uintIn(1, jcss.MaxInt)}, {"root", true, b64V(32, 32)}})},
		{"tid_hash", false, strV(jcss.DefaultStr, func(s string) bool {
			return reDigest.MatchString(s) || rePseudoTicket.MatchString(s)
		})},
		{"bundle_digest", false, digestV()},
		{"map", true, uintIn(MapVersion, MapVersion)},
		{"tier", true, enumV("t1", "t2")},
		{"leaf_key", false, b64V(32, 32)},
	}
}

func verifyExtension(st *LeafState, rec map[string]any, e any, single, evidence bool) (ExportVerdict, error) {
	var ev ExportVerdict
	b, err := encodeGeneric(e)
	if err != nil {
		return ev, err
	}
	// The extension is re-encoded as JCS-S and checked with the common steps (typ, v, members), as every object is.
	v, err := jcss.Parse(b, jcss.Options{MaxBytes: 8192})
	if err != nil || v.Kind != jcss.Object {
		return ev, reason.New(reason.FieldInvalid)
	}
	if str(v, "typ") != TypExportRecord {
		return ev, reason.New(reason.TypeMismatch)
	}
	if num(v, "v") != 1 {
		return ev, reason.New(reason.VersionUnsupported)
	}
	es := append(schema{{"v", true, uintIn(1, 1)}, {"typ", true, strV(jcss.DefaultStr, nil)}, {"fleet", true, fleetIDV()}},
		exportExtSchema()...)
	if err := es.members(v); err != nil {
		return ev, err
	}
	if str(v, "fleet") != st.Fleet {
		return ev, reason.New(reason.WrongFleet)
	}
	ev = ExportVerdict{Log: str(v, "log"), Index: uint64(num(v, "leaf_index")), Tier: str(v, "tier")}
	cp, _ := v.Get("checkpoint")
	size := uint64(num(cp, "size"))
	if size <= ev.Index {
		return ev, reason.New(reason.FieldInvalid)
	}
	_, hasKey := v.Get("leaf_key")
	if ev.Tier == "t1" {
		if hasKey {
			return ev, reason.New(reason.FieldInvalid)
		}
		if err := t1Shapes(rec, v); err != nil {
			return ev, err
		}
	} else if err := t2Shapes(rec, v); err != nil {
		return ev, err
	}
	// Position: the leaf's hash, and the checkpoint over the held log.
	// The record's checkpoint must lie within a cosigned head the verifier holds (section 11): its root is then the
	// root of a prefix of a cosigned log, which is what the cosignature commits to.
	lg := st.Logs[ev.Log]
	if lg == nil || uint64(len(lg.Leaves)) < size || (st.Heads != nil && size > st.Heads[ev.Log]) {
		return ev, reason.New(reason.InclusionInvalid)
	}
	stored := lg.Leaves[ev.Index]
	if !bytes.Equal(leafHash(stored), b64(v, "leaf_hash")) {
		return ev, reason.New(reason.LeafHashMismatch)
	}
	hs := make([]merkle.Hash, size)
	for i := range hs {
		hs[i] = merkle.LeafHash(lg.Leaves[i])
	}
	root := merkle.Root(hs)
	if !bytes.Equal(root[:], b64(cp, "root")) {
		return ev, reason.New(reason.InclusionInvalid)
	}
	bd := newestState(lg.Leaves[:ev.Index+1])
	if got, _ := v.Get("bundle_digest"); (got == nil) != (bd == "") || (got != nil && got.Str != bd) {
		return ev, reason.New(reason.ExportMismatch)
	}
	// The record of the leaf: in clear in an opener log (no key exists, so none may be carried), or opened with the
	// disclosed key; without either, existence and position are all that is proven.
	lv, err := payloadSteps(stored, TypLeaf, LeafCap, leafSchema())
	if err != nil {
		return ev, asLeaf(err)
	}
	var r *Record
	var lk, salt []byte
	if rv, clear := lv.Get("rec"); clear {
		if hasKey {
			return ev, reason.New(reason.FieldInvalid)
		}
		if r, err = clearRecord(rv, ev.Log); err != nil {
			return ev, err
		}
		if ev.Tier == "t1" {
			salt = []byte("no personal member") // opener-log kinds map no value to a pseudonym (section 14.1)
		}
	} else if hasKey {
		lk = b64(v, "leaf_key")
		if r, err = openStateless(stored, lv, lk, ev.Log, int64(ev.Index)); err != nil {
			return ev, err
		}
	} else {
		return ev, nil
	}
	ev.Kind, ev.Opened = r.Kind, true
	// A controller detection's own members are controller assertions; each evidence leaf verifies on its own
	// (section 14.1). Only a break_glass finding with its one leaf is the table applied to that leaf.
	if evidence && (!single || r.Kind != "break_glass") {
		return ev, nil
	}
	ev.ByValue = true
	var cpRoot merkle.Hash
	copy(cpRoot[:], b64(cp, "root"))
	want, err := MapLeaf(MapInput{Fleet: st.Fleet, Log: ev.Log, Index: ev.Index, Stored: stored, Rec: r.V,
		Tier: ev.Tier, Salt: salt, Checkpoint: ExportCheckpoint{Size: size, Root: cpRoot}, BundleDigest: bd, LeafKey: lk})
	if err != nil {
		return ev, reason.New(reason.ExportMismatch)
	}
	wb, err := jcss.Encode(want)
	if err != nil {
		return ev, err
	}
	w, _ := parseJSONNoDup(wb)
	if !sameRecord(rec, w.(map[string]any)) {
		return ev, reason.New(reason.ExportMismatch)
	}
	return ev, nil
}

// clearRecord reads the clear record of an opener-log leaf and checks its schema, as openStateless does.
func clearRecord(rv *jcss.Value, log string) (*Record, error) {
	kind := str(rv, "kind")
	ks, ok := recordSchemas()[kind]
	if !ok || ks.log != logClass(log) {
		return nil, reason.New(reason.LeafInvalid)
	}
	full := append(schema{{"v", true, uintIn(1, 1)}, {"kind", true, strV(jcss.DefaultStr, nil)}, {"t", true, timeV()}},
		ks.s...)
	if err := full.members(rv); err != nil {
		return nil, asLeaf(err)
	}
	return &Record{Kind: kind, V: rv}, nil
}

// openStateless opens one leaf with its disclosed key and checks the record's schema, without the log-order checks of
// op append (sid once, opening before answer): those ran when the held log was replayed, and a second run would
// refuse a valid leaf as a repeat.
func openStateless(stored []byte, v *jcss.Value, lk []byte, log string, idx int64) (*Record, error) {
	bad := reason.New(reason.LeafInvalid)
	if !hmac.Equal(KeyCommitment(lk), b64(v, "kc")) {
		return nil, bad
	}
	pt, err := gcm(lk).Open(nil, LeafNonce(idx), b64(v, "ct"), LeafAAD(stored))
	if err != nil {
		return nil, bad
	}
	r, err := jcss.Parse(pt, jcss.Options{MaxBytes: RecordCap})
	if err != nil {
		return nil, asLeaf(err)
	}
	kind := str(r, "kind")
	ks, ok := recordSchemas()[kind]
	if !ok || ks.log != logClass(log) {
		return nil, bad
	}
	full := append(schema{{"v", true, uintIn(1, 1)}, {"kind", true, strV(jcss.DefaultStr, nil)}, {"t", true, timeV()}},
		ks.s...)
	if err := full.members(r); err != nil {
		return nil, asLeaf(err)
	}
	return &Record{Kind: kind, V: r}, nil
}

// newestState is the bundle_digest of the newest clear state among the given stored leaves, or "".
func newestState(leaves [][]byte) string {
	for i := len(leaves) - 1; i >= 0; i-- {
		v, err := jcss.Parse(leaves[i], jcss.Options{MaxBytes: LeafCap})
		if err != nil {
			continue
		}
		if s, ok := v.Get("state"); ok {
			return str(s, "bundle_digest")
		}
	}
	return ""
}

// sameRecord compares two OCSF records by value, without the producer-context members.
func sameRecord(a, b map[string]any) bool {
	strip := func(m map[string]any) map[string]any {
		c := map[string]any{}
		for k, v := range m {
			c[k] = v
		}
		if md, ok := c["metadata"].(map[string]any); ok {
			n := map[string]any{}
			for k, v := range md {
				if k != "logged_time" {
					n[k] = v
				}
			}
			if p, ok := n["product"].(map[string]any); ok {
				q := map[string]any{}
				for k, v := range p {
					if k != "version" {
						q[k] = v
					}
				}
				n["product"] = q
			}
			c["metadata"] = n
		}
		return c
	}
	return reflect.DeepEqual(strip(a), strip(b))
}

// The members that name a person, key, ticket or session (section 14.1 Tiers), by OCSF path, with their pseudonym
// form at t1; and the members that never leave at t1.
var pseudoPaths = []struct {
	path string
	re   func(string) bool
}{
	{"user.name", rePseudoPerson.MatchString}, {"user.credential_uid", rePseudoKey.MatchString},
	{"actor.user.uid", rePseudoPerson.MatchString}, {"actor.user.name", rePseudoPerson.MatchString},
	{"session.uid", rePseudoSession.MatchString}, {"jumpcheck_ctx.tid_hash", rePseudoTicket.MatchString},
	{"jumpcheck_ctx.key_fp", rePseudoKey.MatchString}, {"jumpcheck_ctx.second", rePseudoPerson.MatchString},
	{"jumpcheck_ctx.sid", rePseudoSession.MatchString}, {"jumpcheck_ctx.approvers", rePseudoPerson.MatchString},
}

var t1Absent = []string{"src_endpoint", "certificate", "jumpcheck_raw", "jumpcheck_ctx.ca_fp",
	"jumpcheck_ctx.serial", "jumpcheck_ctx.query_hash", "jumpcheck_ctx.payload_digest"}

func lookup(m map[string]any, path string) (any, bool) {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		o, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = o[p]; !ok {
			return nil, false
		}
	}
	return cur, true
}

func values(x any) []any {
	if a, ok := x.([]any); ok {
		return a
	}
	return []any{x}
}

func anyPseudo(s string) bool {
	return rePseudoPerson.MatchString(s) || rePseudoKey.MatchString(s) || rePseudoTicket.MatchString(s) ||
		rePseudoSession.MatchString(s)
}

// t1Shapes: at t1 every identifying member is its pseudonym and the t2-only members are absent (SF-21).
func t1Shapes(rec map[string]any, ext *jcss.Value) error {
	for _, p := range pseudoPaths {
		if x, ok := lookup(rec, p.path); ok {
			for _, e := range values(x) {
				if s, ok := e.(string); !ok || !p.re(s) {
					return reason.New(reason.FieldInvalid)
				}
			}
		}
	}
	for _, p := range t1Absent {
		if _, ok := lookup(rec, p); ok {
			return reason.New(reason.FieldInvalid)
		}
	}
	if t, ok := ext.Get("tid_hash"); ok && !rePseudoTicket.MatchString(t.Str) {
		return reason.New(reason.FieldInvalid)
	}
	return nil
}

// t2Shapes: at t2 no identifying member is a pseudonym.
func t2Shapes(rec map[string]any, ext *jcss.Value) error {
	for _, p := range pseudoPaths {
		if x, ok := lookup(rec, p.path); ok {
			for _, e := range values(x) {
				if s, ok := e.(string); ok && anyPseudo(s) {
					return reason.New(reason.FieldInvalid)
				}
			}
		}
	}
	if t, ok := ext.Get("tid_hash"); ok && !reDigest.MatchString(t.Str) {
		return reason.New(reason.FieldInvalid)
	}
	return nil
}

// parseJSONNoDup reads JSON with numbers kept exact and refuses a duplicate member name anywhere: a carrier that
// duplicates a key could show one value and verify another.
func parseJSONNoDup(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := readJSON(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, reason.New(reason.EncInvalid)
	}
	return v, nil
}

func readJSON(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, reason.New(reason.EncInvalid)
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			m := map[string]any{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return nil, reason.New(reason.EncInvalid)
				}
				ks, _ := k.(string)
				if _, dup := m[ks]; dup {
					return nil, reason.New(reason.EncDuplicateKey)
				}
				if m[ks], err = readJSON(d); err != nil {
					return nil, err
				}
			}
			if _, err := d.Token(); err != nil {
				return nil, reason.New(reason.EncInvalid)
			}
			return m, nil
		case '[':
			a := []any{}
			for d.More() {
				e, err := readJSON(d)
				if err != nil {
					return nil, err
				}
				a = append(a, e)
			}
			if _, err := d.Token(); err != nil {
				return nil, reason.New(reason.EncInvalid)
			}
			return a, nil
		}
		return nil, reason.New(reason.EncInvalid)
	case json.Number:
		n, err := strconv.ParseUint(x.String(), 10, 64)
		if err != nil || n > jcss.MaxInt {
			return nil, reason.New(reason.FieldInvalid) // OCSF and Jumpcheck carry unsigned integers only
		}
		return n, nil
	default:
		return x, nil // string, bool, nil
	}
}

// encodeGeneric re-encodes a decoded JSON value as JCS-S (strings must be printable ASCII without a backslash).
func encodeGeneric(x any) ([]byte, error) {
	conv := func(x any) (any, error) { return toJCS(x) }
	v, err := conv(x)
	if err != nil {
		return nil, err
	}
	o, ok := v.(jcss.Obj)
	if !ok {
		return nil, reason.New(reason.FieldInvalid)
	}
	b, err := jcss.Encode(o)
	if err != nil {
		return nil, reason.New(reason.FieldInvalid)
	}
	return b, nil
}

func toJCS(x any) (any, error) {
	switch t := x.(type) {
	case map[string]any:
		o := jcss.Obj{}
		for k, v := range t {
			c, err := toJCS(v)
			if err != nil {
				return nil, err
			}
			o[k] = c
		}
		return o, nil
	case []any:
		a := make([]any, len(t))
		for i, v := range t {
			c, err := toJCS(v)
			if err != nil {
				return nil, err
			}
			a[i] = c
		}
		return a, nil
	case uint64:
		return int64(t), nil
	case string, bool:
		return t, nil
	}
	return nil, reason.New(reason.FieldInvalid) // null
}

// ExportRecord produces the OCSF record of one held leaf (the producer side of section 14): the leaf is opened with
// its disclosed key, mapped with table 1 at the tier, and pointed at the newest cosigned head held for its log. At
// t2 the record carries the leaf key; at t1 the reader's salt makes the pseudonyms and no key leaves.
func (st *LeafState) ExportRecord(log string, idx uint64, tier string, salt []byte, productVersion string) ([]byte, error) {
	lg := st.Logs[log]
	lk := st.LeafKeys[log+"/"+strconv.FormatUint(idx, 10)]
	if lg == nil || idx >= uint64(len(lg.Leaves)) || (lk == nil && !OpenerID(log)) {
		return nil, fmt.Errorf("export: %s:%d is not held with its leaf key", log, idx)
	}
	size := uint64(len(lg.Leaves))
	if h, ok := st.Heads[log]; ok && h < size {
		size = h
	}
	if idx >= size {
		return nil, fmt.Errorf("export: %s:%d is above the newest cosigned head (%d)", log, idx, size)
	}
	stored := lg.Leaves[idx]
	pv, err := payloadSteps(stored, TypLeaf, LeafCap, leafSchema())
	if err != nil {
		return nil, err
	}
	var r *Record
	if rv, clear := pv.Get("rec"); clear {
		r, err = clearRecord(rv, log)
		lk = nil
	} else {
		r, err = openStateless(stored, pv, lk, log, int64(idx))
	}
	if err != nil {
		return nil, err
	}
	hs := make([]merkle.Hash, size)
	for i := range hs {
		hs[i] = merkle.LeafHash(lg.Leaves[i])
	}
	in := MapInput{Fleet: st.Fleet, Log: log, Index: idx, Stored: stored, Rec: r.V, Tier: tier,
		Checkpoint: ExportCheckpoint{Size: size, Root: merkle.Root(hs)}, BundleDigest: newestState(lg.Leaves[:idx+1]),
		ProductVersion: productVersion}
	if tier == "t2" {
		in.LeafKey = lk
	} else {
		in.Salt = salt
	}
	o, err := MapLeaf(in)
	if err != nil {
		return nil, err
	}
	return jcss.Encode(o)
}
