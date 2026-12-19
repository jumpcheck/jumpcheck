package objects

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// TypAuditorBundle is the statement type of an auditor bundle (section 10.7).
const TypAuditorBundle = "jumpcheck-auditor-bundle-v1"

// auditorSkew is the skew used for the bundle's own checks (section 1.5 default).
const auditorSkew = 60

// CheckpointLine is the quorum statement of one verified checkpoint.
type CheckpointLine struct {
	Log                         string
	Size                        uint64
	Cosigned, Witnesses, Quorum int
	Warnings                    []string
}

// Access is one opened access, decoded only from verified leaves.
type Access struct {
	Log, SID, Principal, TicketID, Target, Rule, Kind, Scope, ChangeRef string
	Time, NotBefore, NotAfter, DurMS                                    int64
	Path, Approvers                                                     []string
	Closed                                                              bool
	// Unclosed: no close record; the node's next start declared its open channels closed (node_event unclosed,
	// J12), so the access ended no later than that record.
	Unclosed bool
}

// LogSize is one log of a bundle: the size exported and the newest cosigned size its producer knew.
type LogSize struct {
	Log          string
	Size, Newest uint64
}

// AuditReport is the verdict's content besides accept.
type AuditReport struct {
	Fleet, Genesis, ExportID string
	Created                  int64
	Manifests, Topologies    int
	Checkpoints              []CheckpointLine
	Leaves, Opened           int
	Accesses                 []*Access
	Decisions                map[string][]string // ticket id -> "<approver> <decision>" from the ctl log
	Release, ReleaseReason   string              // who received this bundle, as the release leaves log it
	ReleaseApprover          string              // the read approver id of the release read (10.6.1), empty at T1
	// Withheld counts records the producer held back under 10.5; Newest per log the exported size and the newest
	// cosigned size the producer had verified (equal unless NewestStated says the statement gave one) (10.7, J3).
	Withheld               int
	Newest                 []LogSize
	NewestStated           bool
	ReleaseTo, ReleaseTier string   // the same, structured: the reader's principal and tier
	ReleaseTime            int64    // the release evidence_read's t
	Nodes                  []string // the members of the newest verified topology, sorted (coverage)
	Custody                string   // as declared by the fleet root
	WitnessNames           []string // the names of the newest manifest's witness keys
	// WitnessParties is the newest manifest's witness_parties, in WitnessNames order; nil when it has none. A
	// declaration by the fleet root, never shown by the bundle itself (draft 7).
	WitnessParties []WitnessParty

	ReleaseAnswer string // the opener whose signed answer statement covers this bundle, if any

	Bastions []*BastionLog // the bundle's bastion logs, in statement order (10.9)

	Logs *LeafState // the verified logs, with Heads set: what export records are checked against (section 14)

	// Filter is the principal a filtered bundle opens records of, empty for an unfiltered bundle (10.7.1).
	// FilterLeaves and FilterOpened count the leaves of node and ctl logs and the records opened among them.
	Filter                     string
	FilterLeaves, FilterOpened int

	st        *FleetState
	exportReq string // digest of the JCS-S export request {export_id, logs} (S5)
	ctlOnly   bool   // the statement's logs are ctl alone: no answer statement
	readers   []*Holder
	carried   map[string]bool // receipt envelopes that verified evidence_read leaves carry
	Notes     []string
}

var reSum = regexp.MustCompile(`^([0-9a-f]{64})  (.+)$`)

func bundleBad() error { return reason.New(reason.AuditorBundleInvalid) }

// AuditSteps names the steps of section 10.7 as the verifier reports them (section 17.6); index = step number.
var AuditSteps = [...]string{"", "files", "genesis and chains", "checkpoints", "records", "leaf keys", "release"}

// AuditEvent is one progress report of VerifyAuditorBundleWith (section 17.6): a step running (with a count of what
// it has done so far) or passed. Steps 4 and 5 run in one pass and pass together.
type AuditEvent struct {
	Step        int
	Passed      bool
	Log         string // the log a per-log step is working on; empty otherwise
	Done, Total int    // progress in Unit; Total 0 when not known in advance
	Unit        string // "files", "objects", "logs" or "records"
}

// AuditOptions tunes VerifyAuditorBundleWith. A nil Progress reports nothing.
type AuditOptions struct {
	Progress func(AuditEvent)
	// ContentOnly stops after step 5: an opener checks the bundle it is about to sign, before the release exists
	// (SPEC-opener 4.1 step 7).
	ContentOnly bool
}

// Located says where a refusal of the auditor bundle happened (section 17.6): the step of section 10.7 whose check
// failed, and, when known, the file, the log and the record index (-1 when not a record).
type Located struct {
	Step  int
	Path  string
	Log   string
	Index int64
}

// AuditError is a refusal of VerifyAuditorBundle with its location. Error() is the reason code alone, as for every
// other refusal; Unwrap gives the *reason.Error.
type AuditError struct {
	Located
	Err error
}

func (e *AuditError) Error() string { return e.Err.Error() }
func (e *AuditError) Unwrap() error { return e.Err }

// Code is the reason code of the refusal.
func (e *AuditError) Code() string {
	var r *reason.Error
	if errors.As(e.Err, &r) {
		return r.Code
	}
	return e.Err.Error()
}

// VerifyAuditorBundle runs section 10.7 on a bundle directory against the genesis digest the auditor pinned.
func VerifyAuditorBundle(fsys fs.FS, pinned string) (*AuditReport, error) {
	return VerifyAuditorBundleWith(fsys, pinned, AuditOptions{})
}

// VerifyAuditorBundleWith is VerifyAuditorBundle with progress reports. Each step runs over every log before the next
// step begins, so the first failure is the same for every implementation; a refusal is an *AuditError.
func VerifyAuditorBundleWith(fsys fs.FS, pinned string, opts AuditOptions) (*AuditReport, error) {
	emit := func(e AuditEvent) {
		if opts.Progress != nil {
			opts.Progress(e)
		}
	}
	at := func(step int, p, log string, idx int64, err error) (*AuditReport, error) {
		return nil, &AuditError{Located{step, p, log, idx}, err}
	}

	// Step 1: SHA256SUMS covers every file but itself and README.md; the statement parses.
	sums, err := fs.ReadFile(fsys, "SHA256SUMS")
	if err != nil || len(sums) == 0 || sums[len(sums)-1] != '\n' {
		return at(1, "SHA256SUMS", "", -1, bundleBad())
	}
	listed := map[string]bool{}
	prev := ""
	lines := strings.Split(strings.TrimSuffix(string(sums), "\n"), "\n")
	for i, l := range lines {
		m := reSum.FindStringSubmatch(l)
		if m == nil || !fs.ValidPath(m[2]) || m[2] <= prev || m[2] == "SHA256SUMS" || m[2] == "README.md" {
			return at(1, "SHA256SUMS", "", -1, bundleBad())
		}
		prev = m[2]
		b, err := fs.ReadFile(fsys, m[2])
		if err != nil {
			return at(1, m[2], "", -1, bundleBad())
		}
		if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != m[1] {
			return at(1, m[2], "", -1, bundleBad())
		}
		listed[m[2]] = true
		emit(AuditEvent{Step: 1, Done: i + 1, Total: len(lines), Unit: "files"})
	}
	stray := ""
	walkErr := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && p != "SHA256SUMS" && p != "README.md" && !strings.HasPrefix(p, "release/") && !listed[p] {
			stray = p
			return bundleBad()
		}
		return nil
	})
	if walkErr != nil {
		return at(1, stray, "", -1, bundleBad())
	}
	stmt, _ := fs.ReadFile(fsys, "statement.json")
	sv, err := payloadSteps(stmt, TypAuditorBundle, 65536, schema{
		{"genesis", true, digestV()}, {"export_id", true, idV()}, {"created", true, timeV()},
		{"logs", true, arrayV(1, 64, objV(schema{{"log", true, sealedLogV}, {"size", true, uintIn(1, jcss.MaxInt)}}))},
		// v1 filters a local principal only: the bundle carries no acceptance to tie a partner CA to its label (10.7.1)
		{"filter", false, objV(schema{{"principal", true, strV(jcss.DefaultStr, rePrinc.MatchString)}})},
		// Draft 8 J3: what the producer held back under 10.5, and the newest cosigned sizes it had verified.
		{"withheld", true, uintIn(0, jcss.MaxInt)}, // required: checked against the sealed leaves (red team RT-5)
		{"newest", false, arrayV(1, 64, objV(schema{{"log", true, sealedLogV}, {"size", true, uintIn(1, jcss.MaxInt)}}))},
	})
	if err != nil {
		return at(1, "statement.json", "", -1, bundleBad())
	}
	rep := &AuditReport{Fleet: str(sv, "fleet"), Genesis: str(sv, "genesis"), ExportID: str(sv, "export_id"),
		Created: num(sv, "created"), Decisions: map[string][]string{}, carried: map[string]bool{}}
	if fv, ok := sv.Get("filter"); ok {
		rep.Filter = str(fv, "principal")
	}
	wv, _ := sv.Get("withheld")
	rep.Withheld = int(wv.Num)
	logsV, _ := sv.Get("logs")
	type logSpec struct {
		name   string
		size   uint64
		leaves [][]byte
		hashes []merkle.Hash
		heads  Heads
	}
	var logs []*logSpec
	var records int
	var reqLogs []any
	for i := range logsV.Arr {
		l := &logSpec{name: str(&logsV.Arr[i], "log"), size: uint64(num(&logsV.Arr[i], "size"))}
		if i > 0 && l.name <= logs[i-1].name {
			return at(1, "statement.json", "", -1, bundleBad())
		}
		logs = append(logs, l)
		records += int(l.size)
		rep.Newest = append(rep.Newest, LogSize{Log: l.name, Size: l.size, Newest: l.size})
		reqLogs = append(reqLogs, jcss.Obj{"log": l.name, "size": int64(l.size)})
	}
	// newest: one entry per statement log, in the same order, never below the exported size.
	if nv, ok := sv.Get("newest"); ok {
		if len(nv.Arr) != len(logs) {
			return at(1, "statement.json", "", -1, bundleBad())
		}
		for i := range nv.Arr {
			n := uint64(num(&nv.Arr[i], "size"))
			if str(&nv.Arr[i], "log") != logs[i].name || n < logs[i].size {
				return at(1, "statement.json", "", -1, bundleBad())
			}
			rep.Newest[i].Newest = n
		}
		rep.NewestStated = true
	}
	// The export request the reader receipted before anything was opened (S5): its digest is the receipt's query.
	reqObj := jcss.Obj{"export_id": rep.ExportID, "logs": reqLogs}
	if rep.Filter != "" { // a filtered bundle's receipt names its filter (10.7.1)
		reqObj["filter"] = jcss.Obj{"principal": rep.Filter}
	}
	req, err := jcss.Encode(reqObj)
	if err != nil {
		return at(1, "statement.json", "", -1, bundleBad())
	}
	rep.exportReq = Digest(req)
	rep.ctlOnly = len(logs) == 1 && logs[0].name == "ctl"
	emit(AuditEvent{Step: 1, Passed: true, Done: len(lines), Total: len(lines), Unit: "files"})

	// Step 2: the pin, then the manifest and topology chains, each object at its own issued time.
	g1, err := fs.ReadFile(fsys, "manifests/0001.json")
	if err != nil {
		return at(2, "manifests/0001.json", "", -1, bundleBad())
	}
	if rep.Genesis != pinned || Digest(g1) != pinned {
		return at(2, "manifests/0001.json", "", -1, reason.New(reason.GenesisMismatch))
	}
	st := &FleetState{Fleet: rep.Fleet, Genesis: pinned, Skew: auditorSkew}
	objects := 0
	chain := func(dir string, verify func(env []byte) ([]byte, error)) (int, string, error) {
		n, read := 0, 0
		for serial := 1; ; serial++ {
			name := dir + "/" + pad4(serial) + ".json"
			payload, err := fs.ReadFile(fsys, name)
			if err != nil {
				break
			}
			read++
			var sigs [][]byte
			for i := 1; ; i++ {
				sn := name + ".sig"
				if i > 1 {
					sn += "." + strconv.Itoa(i)
				}
				a, err := fs.ReadFile(fsys, sn)
				if err != nil {
					break
				}
				blob, err := sshsig.DecodeArmor(a)
				if err != nil {
					return n, sn, err
				}
				read++
				sigs = append(sigs, blob)
			}
			if len(sigs) == 0 {
				return n, name, bundleBad()
			}
			pv, err := jcss.Parse(payload, jcss.Options{MaxBytes: BundleCap})
			if err != nil {
				return n, name, err
			}
			st.Now = num(pv, "issued")
			if _, err := verify(envelope.Encode(payload, sigs...)); err != nil {
				return n, name, err
			}
			n++
			objects++
			emit(AuditEvent{Step: 2, Done: objects, Unit: "objects"})
		}
		if n == 0 {
			return 0, dir + "/" + pad4(1) + ".json", bundleBad()
		}
		// Every file of the chain is one read above: another spelling of a serial (00001.json) or a file past a
		// gap would let a producer show a shorter chain than it holds (red team 2026-12-12 RT-4).
		if es, err := fs.ReadDir(fsys, dir); err != nil || len(es) != read {
			return n, dir + "/", bundleBad()
		}
		return n, "", nil
	}
	var where string
	if rep.Manifests, where, err = chain("manifests", func(env []byte) ([]byte, error) {
		m, err := VerifyManifest(st, env)
		if err == nil {
			st.Manifests = append(st.Manifests, m.Payload)
		}
		return nil, err
	}); err != nil {
		return at(2, where, "", -1, err)
	}
	if rep.Topologies, where, err = chain("topologies", func(env []byte) ([]byte, error) {
		t, err := VerifyTopology(st, env)
		if err == nil {
			st.Topologies = append(st.Topologies, t.Payload)
		}
		return nil, err
	}); err != nil {
		return at(2, where, "", -1, err)
	}
	man, _ := st.Stored()
	emit(AuditEvent{Step: 2, Passed: true, Done: objects, Unit: "objects"})

	// Step 3, for every log: checkpoints in size order, each consistent with the one before; the leaves 0 .. size-1,
	// and nothing else, hash to the last root.
	var ctlHashes []merkle.Hash
	var ctlHeads Heads
	cosigned := map[string]int64{} // per log, the newest cosignature of its last checkpoint
	for li, l := range logs {
		emit(AuditEvent{Step: 3, Log: l.name, Done: li, Total: len(logs), Unit: "logs"})
		dir := "logs/" + l.name
		ents, _ := fs.ReadDir(fsys, dir+"/checkpoints")
		var sizes []uint64
		for _, e := range ents {
			s, err := strconv.ParseUint(strings.TrimSuffix(e.Name(), ".txt"), 10, 63)
			if err != nil || !strings.HasSuffix(e.Name(), ".txt") || strconv.FormatUint(s, 10)+".txt" != e.Name() {
				return at(3, dir+"/checkpoints/"+e.Name(), l.name, -1, bundleBad())
			}
			sizes = append(sizes, s)
		}
		sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
		if len(sizes) == 0 || sizes[len(sizes)-1] != l.size {
			return at(3, dir+"/checkpoints", l.name, -1, bundleBad())
		}
		l.heads = Heads{}
		cpSt := *st
		cpSt.Now = rep.Created
		var last *Checkpoint
		for i, s := range sizes {
			cpName := dir + "/checkpoints/" + strconv.FormatUint(s, 10) + ".txt"
			note, _ := fs.ReadFile(fsys, cpName)
			var proof []merkle.Hash
			if i > 0 {
				pName := dir + "/consistency/" + strconv.FormatUint(sizes[i-1], 10) + "-" + strconv.FormatUint(s, 10) + ".txt"
				pb, err := fs.ReadFile(fsys, pName)
				if err != nil {
					return at(3, pName, l.name, -1, bundleBad())
				}
				if proof, err = hashLines(pb); err != nil {
					return at(3, pName, l.name, -1, bundleBad())
				}
			}
			cp, w, err := VerifyCheckpoint(&cpSt, l.heads, note, proof)
			if err != nil {
				return at(3, cpName, l.name, -1, err)
			}
			if cp.Log != l.name {
				return at(3, cpName, l.name, -1, reason.New(reason.CheckpointOrigin))
			}
			l.heads.Accept(cp)
			last = cp
			cosigned[l.name] = cp.CosignTime
			rep.Checkpoints = append(rep.Checkpoints, CheckpointLine{l.name, cp.Size, cp.Cosigned, cp.Witnesses, cp.Quorum, w})
		}
		for i := uint64(0); i < l.size; i++ {
			name := dir + "/leaves/" + strconv.FormatUint(i, 10) + ".json"
			b, err := fs.ReadFile(fsys, name)
			if err != nil {
				return at(3, name, l.name, int64(i), bundleBad())
			}
			l.leaves = append(l.leaves, b)
			l.hashes = append(l.hashes, merkle.LeafHash(b))
		}
		if n, _ := fs.ReadDir(fsys, dir+"/leaves"); uint64(len(n)) != l.size {
			return at(3, dir+"/leaves", l.name, -1, bundleBad())
		}
		if merkle.Root(l.hashes) != last.Root {
			return at(3, dir+"/leaves", l.name, -1, reason.New(reason.InclusionInvalid))
		}
		if l.name == "ctl" {
			ctlHashes, ctlHeads = l.hashes, l.heads
		}
	}
	emit(AuditEvent{Step: 3, Passed: true, Done: len(logs), Total: len(logs), Unit: "logs"})

	// Steps 4 and 5, for every log: each leaf passes op append with its leaf key; auth_ok against the bundle in force,
	// evidence_read against the readers; a disclosed key must match its commitment and may only be disclosed once
	// the certificate expired. One pass; a refusal is located at the step whose check failed.
	ls := &LeafState{Fleet: rep.Fleet, Manifest: man, LeafKeys: map[string][]byte{}, Nodes: map[string]*FleetState{}}
	for _, p := range st.Manifests { // read approvals are judged against the manifest in force at the record (10.6.1)
		if m, err := ParseManifest(p); err == nil {
			ls.History = append(ls.History, m)
		}
	}
	rds, _ := fs.ReadDir(fsys, "readers")
	for _, e := range rds {
		name := "readers/" + e.Name()
		b, _ := fs.ReadFile(fsys, name)
		h, err := VerifyHolderKept(st, b)
		if err != nil {
			return at(4, name, "", -1, err)
		}
		if h.Kind != "reader" || h.Principal+".json" != e.Name() {
			return at(4, name, "", -1, bundleBad())
		}
		ls.Readers = append(ls.Readers, h)
	}
	bySID := map[string]*Access{}
	sel := newSelection(st)
	done, sealed := 0, 0
	for _, l := range logs {
		dir := "logs/" + l.name
		keys, _ := fs.ReadDir(fsys, dir+"/keys")
		for _, e := range keys {
			idx, err := strconv.ParseUint(strings.TrimSuffix(e.Name(), ".key"), 10, 63)
			kb, _ := fs.ReadFile(fsys, dir+"/keys/"+e.Name())
			key, kerr := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(kb), "\n"))
			if err != nil || idx >= l.size || kerr != nil || len(key) != 32 || strconv.FormatUint(idx, 10)+".key" != e.Name() {
				return at(5, dir+"/keys/"+e.Name(), l.name, -1, bundleBad())
			}
			ls.LeafKeys[l.name+"/"+strconv.FormatUint(idx, 10)] = key
		}
		var bst *BastionLog
		if BastionID(l.name) { // an adapter's log: no state, no bundle in force (10.9)
			bst = &BastionLog{Log: l.name, Events: map[string]int{}, Until: cosigned[l.name]}
			rep.Bastions = append(rep.Bastions, bst)
		} else if l.name != "ctl" { // the node's bundle in force: the one the log's latest clear state names
			if nst, err := auditorNode(fsys, st, l.name, l.leaves); err != nil {
				return at(4, "bundles/"+l.name, l.name, -1, err)
			} else if nst != nil {
				ls.Nodes[l.name] = nst
			} else {
				rep.Notes = append(rep.Notes, "log "+l.name+": no clear state, auth_ok leaves not checked against a bundle")
			}
		}
		if !OpenerID(l.name) {
			rep.FilterLeaves += len(l.leaves)
		}
		for i, b := range l.leaves {
			name := dir + "/leaves/" + strconv.Itoa(i) + ".json"
			key := ls.LeafKeys[l.name+"/"+strconv.Itoa(i)]
			r, err := ls.Append(b)
			if err != nil {
				step := 4
				if key != nil && kcMismatch(b, key) {
					step = 5
				}
				return at(step, name, l.name, int64(i), err)
			}
			rep.Leaves++
			done++
			emit(AuditEvent{Step: 4, Log: l.name, Done: done, Total: records, Unit: "records"})
			if r == nil {
				if !OpenerID(l.name) && !EpochLeaf(b) {
					sealed++ // a record the bundle does not open: withheld, or (filtered) not selected
					if bst != nil {
						bst.Sealed++
					}
				}
				continue
			}
			rep.Opened++
			if bst != nil {
				bst.add(r)
			}
			if !OpenerID(l.name) {
				if rep.Filter != "" && !sel.take(l.name, r, rep.Filter) { // 10.7.1: only the principal's records
					return at(5, name, l.name, int64(i), bundleBad())
				}
				rep.FilterOpened++
			}
			if err := rep.ledger(l.name, r, bySID); err != nil {
				step := 4
				var re *reason.Error
				if errors.As(err, &re) && re.Code == reason.AuditorBundleInvalid {
					step = 5 // ledger refuses with auditor_bundle_invalid only for a key disclosed before expiry
				}
				return at(step, name, l.name, int64(i), err)
			}
		}
	}
	emit(AuditEvent{Step: 4, Passed: true, Done: done, Total: records, Unit: "records"})
	// The stated withheld count accounts for the sealed records (RT-5): in a whole bundle every sealed record is
	// withheld; in a filtered one the withheld are among the sealed. A producer cannot hide a record as "not there".
	if (rep.Filter == "" && sealed != rep.Withheld) || rep.Withheld > sealed {
		return at(5, "statement.json", "", -1, bundleBad())
	}
	emit(AuditEvent{Step: 5, Passed: true})
	// The verified logs and their cosigned sizes, for export records checked against this bundle (section 14).
	ls.Heads = map[string]uint64{}
	for _, c := range rep.Checkpoints {
		if c.Size > ls.Heads[c.Log] {
			ls.Heads[c.Log] = c.Size
		}
	}
	rep.Logs = ls

	// Step 6: the release.
	if opts.ContentOnly {
		return rep, nil
	}
	emit(AuditEvent{Step: 6})
	if err := rep.release(fsys, st, man, ls, sums, ctlHashes, ctlHeads); err != nil {
		return at(6, "release/", "ctl", -1, err)
	}
	emit(AuditEvent{Step: 6, Passed: true})
	// Any manifest in the chain counts: a waiver later withdrawn still covered the reads logged under it.
	for _, m := range ls.History {
		if m.ReadApprovalWaived() {
			rep.Notes = append(rep.Notes, "a manifest of this fleet waives the second person for T2 reads: one person "+
				"may re-identify people, themselves included (SPEC-formats 10.6.1)")
			break
		}
	}
	rep.Notes = append(rep.Notes, "custody "+man.Custody()+", declared by the fleet root: who holds the audit key is the fleet's statement, not something this bundle can show")
	rep.Notes = append(rep.Notes, "the ctl log is an operator statement: approvals in it carry the approvers' own signatures; deny decisions and its completeness are vouched for by the operator")
	for _, c := range rep.Checkpoints {
		if len(c.Warnings) > 0 {
			rep.Notes = append(rep.Notes, "witness quorum "+strconv.Itoa(c.Quorum)+" of "+strconv.Itoa(c.Witnesses)+
				" is not a strict majority: two disjoint witness sets could each have cosigned a different history")
			break
		}
	}
	rep.Custody = man.Custody()
	if t, err := st.StoredTopology(); err == nil && t != nil {
		for _, m := range t.Members {
			rep.Nodes = append(rep.Nodes, m.Node)
		}
		sort.Strings(rep.Nodes)
	}
	if w, ok := man.V.Get("witnesses"); ok {
		if ks, ok := w.Get("keys"); ok {
			for _, k := range ks.Arr {
				if vk, err := ParseWitnessVkey(k.Str); err == nil {
					rep.WitnessNames = append(rep.WitnessNames, vk.Name)
				}
			}
			if wp, ok := man.V.Get("witness_parties"); ok {
				by := map[string]*jcss.Value{}
				for i := range wp.Arr {
					by[str(&wp.Arr[i], "key")] = &wp.Arr[i]
				}
				for _, k := range ks.Arr {
					if d := by[k.Str]; d != nil {
						rep.WitnessParties = append(rep.WitnessParties, WitnessParty{Party: str(d, "party"),
							Independent: str(d, "trust") == "independent"})
					}
				}
			}
		}
	}
	rep.st, rep.readers = st, ls.Readers
	return rep, nil
}

// kcMismatch reports whether a disclosed leaf key does not match the stored leaf's key commitment (step 5).
func kcMismatch(stored, key []byte) bool {
	v, err := jcss.Parse(stored, jcss.Options{MaxBytes: LeafCap})
	if err != nil {
		return false
	}
	kc := b64(v, "kc")
	return kc != nil && !hmac.Equal(KeyCommitment(key), kc)
}

// CheckHeld is check_receipts for an auditor with the bundle (section 10.6): the held receipt against the opened
// evidence_read leaves of the verified bundle, at the auditor's time now.
func (rep *AuditReport) CheckHeld(held []byte, now int64) error {
	_, _, err := rep.HeldState(held, now)
	return err
}

// HeldState is CheckHeld with the state of an accepted receipt (section 17.6): ReceiptLogged, or ReceiptPending with
// the time from which, still not logged, it is receipt_unlogged.
func (rep *AuditReport) HeldState(held []byte, now int64) (string, int64, error) {
	st := *rep.st
	st.Now = now
	return CheckHeldState(&st, rep.readers, held, func(b []byte) bool { return rep.carried[string(b)] })
}

// ReleaseWindow is how long after `created` the release (evidence_read, export, checkpoint) may follow (F10).
const ReleaseWindow = 86400

// release is step 6 (F10): the part that logs this bundle's own delivery. Its ctl leaves continue the bundle's ctl
// log; one evidence_read carries exactly release/receipt.json, and the export leaf names this bundle by the digest
// of SHA256SUMS.
func (rep *AuditReport) release(fsys fs.FS, st *FleetState, man *Manifest, ls *LeafState, sums []byte, ctlHashes []merkle.Hash, heads Heads) error {
	rs, err := fs.ReadFile(fsys, "release/SHA256SUMS")
	if err != nil || ctlHashes == nil || len(rs) == 0 || rs[len(rs)-1] != '\n' {
		return bundleBad()
	}
	listed := map[string]bool{}
	prev := ""
	for _, l := range strings.Split(strings.TrimSuffix(string(rs), "\n"), "\n") {
		m := reSum.FindStringSubmatch(l)
		if m == nil || !strings.HasPrefix(m[2], "release/") || m[2] <= prev || m[2] == "release/SHA256SUMS" {
			return bundleBad()
		}
		prev = m[2]
		b, err := fs.ReadFile(fsys, m[2])
		if s := sha256.Sum256(b); err != nil || hex.EncodeToString(s[:]) != m[1] {
			return bundleBad()
		}
		listed[m[2]] = true
	}
	if fs.WalkDir(fsys, "release", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && p != "release/SHA256SUMS" && !listed[p] {
			return bundleBad()
		}
		return nil
	}) != nil {
		return bundleBad()
	}
	// The ctl checkpoint after the release, consistent with the bundle's last ctl head.
	note, err1 := fs.ReadFile(fsys, "release/ctl/checkpoint.txt")
	pb, err2 := fs.ReadFile(fsys, "release/ctl/consistency.txt")
	if err1 != nil || err2 != nil {
		return bundleBad()
	}
	proof, err := hashLines(pb)
	if err != nil {
		return err
	}
	cpSt := *st
	cpSt.Now = rep.Created + ReleaseWindow
	cp, w, err := VerifyCheckpoint(&cpSt, heads, note, proof)
	if err != nil {
		return err
	}
	if cp.Log != "ctl" || cp.Size <= uint64(len(ctlHashes)) {
		return bundleBad()
	}
	rep.Checkpoints = append(rep.Checkpoints, CheckpointLine{"ctl", cp.Size, cp.Cosigned, cp.Witnesses, cp.Quorum, w})
	hashes := append([]merkle.Hash(nil), ctlHashes...)
	var leaves [][]byte
	for i := uint64(len(ctlHashes)); i < cp.Size; i++ {
		n := strconv.FormatUint(i, 10)
		b, err1 := fs.ReadFile(fsys, "release/ctl/leaves/"+n+".json")
		if err1 == nil && EpochLeaf(b) { // an epoch leaf hides nothing and has no key (a controller restart writes one)
			leaves = append(leaves, b)
			hashes = append(hashes, merkle.LeafHash(b))
			continue
		}
		if err1 != nil {
			return bundleBad()
		}
		// Only the release's own leaves (the evidence_read of this export and its export leaf) need a key; any other
		// leaf between them ships sealed, so a release discloses no other reader's read (red team RT-1, RT-2).
		if kb, err2 := fs.ReadFile(fsys, "release/ctl/keys/"+n+".key"); err2 == nil {
			key, kerr := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(kb), "\n"))
			if kerr != nil || len(key) != 32 {
				return bundleBad()
			}
			ls.LeafKeys["ctl/"+n] = key
		}
		leaves = append(leaves, b)
		hashes = append(hashes, merkle.LeafHash(b))
	}
	if merkle.Root(hashes) != cp.Root {
		return reason.New(reason.InclusionInvalid)
	}
	receipt, err := fs.ReadFile(fsys, "release/receipt.json")
	if err != nil {
		return bundleBad()
	}
	want := Digest(sums)
	read, export, foreign := false, false, false
	var requestID string
	var tRead int64
	for _, b := range leaves {
		r, err := ls.Append(b)
		if err != nil {
			return err
		}
		rep.Leaves++
		if r == nil {
			continue // an epoch leaf, or another reader's leaf, sealed
		}
		rep.Opened++
		v := r.V
		t := num(v, "t")
		switch r.Kind {
		case "evidence_read":
			rep.carried[string(b64(v, "receipt"))] = true
			if string(b64(v, "receipt")) == string(receipt) {
				// Receipt first (S5, OP0): the read is logged at or before the bundle is made, and it receipted
				// the export request (export_id and logs with their sizes), not the content.
				if read || t > rep.Created || str(v, "surface") != "export" || str(v, "export_id") != rep.ExportID ||
					str(v, "query_hash") != rep.exportReq {
					return reason.New(reason.ExportMismatch)
				}
				read, tRead = true, t
				requestID = str(v, "request_id")
				rep.Release = "read by " + str(v, "principal") + " (" + str(v, "tier") + ") at " + strconv.FormatInt(t, 10)
				rep.ReleaseTo, rep.ReleaseTier, rep.ReleaseTime = str(v, "principal"), str(v, "tier"), t
				if s := b64(v, "reason"); len(s) > 0 {
					rep.ReleaseReason = string(s)
				}
				rep.ReleaseApprover = str(v, "second")
			} else {
				foreign = true
			}
		case "export":
			if str(v, "export_id") == rep.ExportID {
				if t < rep.Created || t > rep.Created+ReleaseWindow || export || str(v, "format") != "auditor-bundle" ||
					str(v, "digest") != want {
					return reason.New(reason.ExportMismatch)
				}
				export = true
			} else {
				foreign = true
			}
		case "approval": // access approvals in the stretch may be disclosed (operator decision 2026-12-12)
		default:
			foreign = true
		}
	}
	if !read || !export {
		return reason.New(reason.ExportMismatch)
	}
	// A release discloses its own read, its export leaf and access approvals, nothing else: another reader's read or
	// another export opened here is a disclosure (red team RT-2).
	if foreign {
		return bundleBad()
	}
	// The opener's answer statement (S5): its signed word that it answered this receipt with this bundle, whose
	// answer bytes are SHA256SUMS. A ctl-only bundle is answered by the controller and has none.
	ans, aerr := fs.ReadFile(fsys, "release/answer.json")
	if rep.ctlOnly {
		if aerr == nil {
			return bundleBad()
		}
		return nil
	}
	if aerr != nil {
		return reason.New(reason.ExportMismatch)
	}
	as, err := VerifyAnswer(man, rep.Created+ReleaseWindow, st.Skew, AnswerRead{Fleet: rep.Fleet, RequestID: requestID,
		Receipt: receipt}, ans, sums)
	if err != nil {
		return err
	}
	if ta := num(as.V, "time"); ta < tRead || ta > rep.Created+ReleaseWindow {
		return reason.New(reason.ExportMismatch)
	}
	rep.ReleaseAnswer = str(as.V, "log")
	return nil
}

func pad4(n int) string {
	s := strconv.Itoa(n)
	for len(s) < 4 {
		s = "0" + s
	}
	return s
}

func hashLines(b []byte) ([]merkle.Hash, error) {
	var out []merkle.Hash
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if l == "" {
			continue
		}
		h, err := base64.StdEncoding.Strict().DecodeString(l)
		if err != nil || len(h) != 32 {
			return nil, bundleBad()
		}
		var x merkle.Hash
		copy(x[:], h)
		out = append(out, x)
	}
	return out, nil
}

// auditorNode builds a node's state for the auth_ok checks: the bundle the log's latest clear state names, verified
// at its own issued time against the chains. nil when the log has no state.
func auditorNode(fsys fs.FS, st *FleetState, log string, leaves [][]byte) (*FleetState, error) {
	serial, digest := int64(0), ""
	for _, b := range leaves {
		v, err := jcss.Parse(b, jcss.Options{MaxBytes: LeafCap})
		if err != nil {
			continue // Append refuses it with its own reason
		}
		if s, ok := v.Get("state"); ok {
			serial, digest = num(s, "bundle_serial"), str(s, "bundle_digest")
		}
	}
	if serial == 0 {
		return nil, nil
	}
	env, err := fs.ReadFile(fsys, path.Join("bundles", log, strconv.FormatInt(serial, 10)+".json"))
	if err != nil {
		return nil, bundleBad()
	}
	e, err := envelope.Parse(env, BundleCap)
	if err != nil {
		return nil, err
	}
	if Digest(e.Payload) != digest { // generator reading 47: bundle_digest is the digest of the bundle payload
		return nil, bundleBad()
	}
	w, err := jcss.Parse(e.Payload, jcss.Options{MaxBytes: BundleCap})
	if err != nil {
		return nil, err
	}
	nst := *st
	nst.Now = num(w, "issued")
	nst.Bundle = BundleContext{Node: log, Version: "65535.65535.65535"}
	nst.Node = NodeState{SIDs: map[string]bool{}, Spent: map[string]bool{}}
	b, err := VerifyBundle(&nst, nst.Bundle, env)
	if err != nil {
		return nil, err
	}
	nst.ApplyBundle(b)
	return &nst, nil
}

// ledger adds an opened record to the report. An auth_ok key may only be disclosed once its certificate expired
// (section 10.5).
func (rep *AuditReport) ledger(log string, r *Record, bySID map[string]*Access) error {
	v := r.V
	switch r.Kind {
	case "auth_ok":
		c, err := ParseCert(b64(v, "cert"), true)
		if err != nil {
			return reason.New(reason.LeafEvidenceInvalid)
		}
		if AuthStillValid(r, rep.Created) {
			return bundleBad()
		}
		a := &Access{Log: log, SID: str(v, "sid"), Principal: str(v, "principal"), Time: num(v, "t")}
		if text, ok := c.extValue(ExtTicket); ok {
			if ct, err := parseContainer(text); err == nil {
				for i, f := range ct.fleets {
					if f != rep.Fleet {
						continue
					}
					if e, err := envelope.Parse(ct.segments[i], SegmentCap); err == nil {
						if p, err := jcss.Parse(e.Payload, jcss.Options{MaxBytes: SegmentCap}); err == nil {
							a.TicketID, a.Scope = str(p, "ticket_id"), str(p, "scope")
							a.NotBefore, a.NotAfter, a.ChangeRef = num(p, "not_before"), num(p, "not_after"), str(p, "reason_ref")
							if pa, ok := p.Get("path"); ok {
								for _, g := range pa.Arr {
									a.Path = append(a.Path, g.Str)
								}
							}
							if to, ok := p.Get("to"); ok {
								a.Target, a.Rule, a.Kind = str(to, "target"), str(to, "rule"), str(to, "kind")
							}
						}
					}
				}
			}
		}
		bySID[a.SID] = a
		rep.Accesses = append(rep.Accesses, a)
	case "ticket_use":
		if a := bySID[str(v, "sid")]; a != nil {
			if ap, ok := v.Get("approvers"); ok {
				for _, x := range ap.Arr {
					a.Approvers = append(a.Approvers, x.Str)
				}
			}
		}
	case "close":
		if a := bySID[str(v, "sid")]; a != nil {
			a.Closed, a.DurMS = true, num(v, "dur_ms")
		}
	case "node_event":
		if str(v, "event") == "unclosed" { // J12: every earlier access of this log without a close ends here
			for _, a := range rep.Accesses {
				if a.Log == log && !a.Closed {
					a.Closed, a.Unclosed, a.DurMS = true, true, (num(v, "t")-a.Time)*1000
				}
			}
		}
	case "evidence_read":
		rep.carried[string(b64(v, "receipt"))] = true
	case "approval":
		id := str(v, "ticket_id")
		rep.Decisions[id] = append(rep.Decisions[id], str(v, "approver")+" "+str(v, "decision"))
	}
	return nil
}

// WitnessParty is the fleet root's declaration about one witness: who runs it and whether it is independent of the
// fleet's owner.
type WitnessParty struct {
	Party       string
	Independent bool
}

// WitnessDeclaration says in words who runs the witnesses, as the fleet root declared it: "2 witnesses, both
// internal to Noordkust", never a bare "2 of 2" (ceremony-toolset 3.3). Empty when the manifest declares nothing.
func (r *AuditReport) WitnessDeclaration() string {
	ps := r.WitnessParties
	if len(ps) == 0 {
		return ""
	}
	n := fmt.Sprintf("%d witnesses", len(ps))
	if len(ps) == 1 {
		n = "1 witness"
	}
	all := "all"
	if len(ps) == 2 {
		all = "both"
	}
	var in, ind []string
	inParty := map[string]bool{}
	for _, p := range ps {
		if p.Independent {
			ind = append(ind, p.Party)
		} else {
			in = append(in, p.Party)
			inParty[p.Party] = true
		}
	}
	switch {
	case len(ind) == 0 && len(inParty) == 1:
		if len(ps) == 1 {
			return n + ", internal to " + in[0]
		}
		return n + ", " + all + " internal to " + in[0]
	case len(ind) == 0:
		return n + ", " + all + " internal: " + strings.Join(in, ", ")
	case len(in) == 0:
		return n + ", " + all + " independent: " + strings.Join(ind, ", ")
	}
	return fmt.Sprintf("%s: %d internal (%s), %d independent (%s)", n, len(in), strings.Join(in, ", "), len(ind),
		strings.Join(ind, ", "))
}
