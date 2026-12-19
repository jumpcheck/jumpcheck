package opener

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jumpcheck/jumpcheck/controller/ctllog"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// exportRequest is an export of every demo log at its newest cosigned size.
func (r *rig) exportRequest(id string) (*objects.ExportRequest, []byte) {
	r.t.Helper()
	req := &objects.ExportRequest{ExportID: id}
	logs := []string{"ctl", "node-1", "node-3"}
	if len(r.fleet.CheckpointList("bst-ovh")) > 0 { // DemoOpts.BastionLog; bst-ovh sorts before ctl
		logs = append([]string{"bst-ovh"}, logs...)
	}
	for _, l := range logs {
		cps := r.fleet.CheckpointList(l)
		req.Logs = append(req.Logs, objects.LogSize{Log: l, Size: cps[len(cps)-1].Size})
	}
	b, err := req.Encode()
	if err != nil {
		r.t.Fatal(err)
	}
	return req, b
}

// export asks for an export as erin, has read-quinn approve it and signs the receipt while the opener takes one
// step; it returns the request id and the receipt's status.
func (r *rig) export(o *Opener, req *objects.ExportRequest, reqB []byte, approve bool) (string, int, map[string]any) {
	r.t.Helper()
	return r.exportAs(o, req, reqB, approve, approve)
}

// exportAs is export; step says whether the opener takes the job (it does not when the controller refuses).
func (r *rig) exportAs(o *Opener, req *objects.ExportRequest, reqB []byte, approve, step bool) (string, int, map[string]any) {
	r.t.Helper()
	body, _ := json.Marshal(map[string]string{"request": vecgen.B64(reqB), "reason": vecgen.B64([]byte("audit 2027"))})
	code, offer := r.post("/reads/exports", body)
	if code != 201 {
		r.t.Fatalf("export offer: %d %v", code, offer)
	}
	id := offer["request_id"].(string)
	var logs []any
	top := uint64(0)
	for _, l := range req.Logs {
		logs, top = append(logs, l.Log), max(top, l.Size)
	}
	p := vecgen.Obj{"v": 1, "typ": objects.NSReceipt, "fleet": r.fleet.ID, "request_id": id, "reader": "erin",
		"tier": "t2", "surface": "export", "query": offer["query"], "export_id": req.ExportID,
		"answer_key": vecgen.B64(r.answer.PublicKey().Bytes()), "logs": logs, "from_idx": 0, "to_idx": int64(top) - 1,
		"reason": vecgen.B64([]byte("audit 2027")), "nonce": vecgen.B64(make([]byte, 16)), "time": now - 5}
	payload := vecgen.Enc(p)
	sig, err := sshsig.Sign(edKey("reader-a-erin"), objects.NSReceipt, payload)
	if err != nil {
		r.t.Fatal(err)
	}
	in := map[string]string{"envelope": vecgen.B64(envelope.Encode(payload, sig))}
	if approve {
		in["second"] = "read-quinn"
		in["second_approval"] = vecgen.B64(vecgen.DemoReadApproval(id, offer["query"].(string), "erin", now-30))
	}
	b, _ := json.Marshal(in)
	var wg sync.WaitGroup
	var n int
	var serr error
	if step {
		wg.Add(1)
		go func() { defer wg.Done(); n, serr = o.Step(context.Background()) }()
	}
	code, rel := r.post("/reads/"+id+"/receipt", b)
	wg.Wait()
	if step && (serr != nil || n != 1) {
		r.t.Fatalf("opener step: %d jobs, %v", n, serr)
	}
	return id, code, rel
}

// An export through the controller and the opener verifies as an auditor bundle: the receipt with its read
// approval, the opener's sealed part, the controller's part and release/, merged by the reader's tool.
func TestExportThroughTheOpener(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	req, reqB := r.exportRequest("audit-2027")
	id, code, rel := r.export(o, req, reqB, true)
	if code != 202 {
		t.Fatalf("receipt: %d %v", code, rel)
	}
	code, got := r.get("/reads/" + id + "/export")
	if code != 202 || got["state"] != "waiting for a cosigned ctl checkpoint" {
		t.Fatalf("before the checkpoint: %d %v", code, got)
	}
	led := r.srv.Ledger.(*ctllog.Ledger)
	note, err := led.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if err := led.Publish(cosign(note, now-10)); err != nil {
		t.Fatal(err)
	}
	code, got = r.get("/reads/" + id + "/export")
	if code != 200 {
		t.Fatalf("export: %d %v", code, got)
	}
	stmt, ans, err := objects.OpenAnswer(r.answer, r.fleet.ID, id, b64d(t, got["answer"]))
	if err != nil {
		t.Fatal(err)
	}
	part := map[string][]byte{}
	for p, v := range got["files"].(map[string]any) {
		part[p] = b64d(t, v)
	}
	files, err := objects.AssembleExport(r.fleet.ID, "audit-2027", ans, stmt, part)
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{}
	for p, b := range files {
		fsys[p] = &fstest.MapFile{Data: b}
	}
	rep, err := objects.VerifyAuditorBundle(fsys, vecgen.DemoGenesis())
	if err != nil {
		if ae, ok := err.(*objects.AuditError); ok {
			t.Fatalf("bundle: %v at step %d %s (log %q, index %d)", err, ae.Step, ae.Path, ae.Log, ae.Index)
		}
		t.Fatalf("bundle: %v", err)
	}
	if rep.ReleaseTo != "erin" || rep.ReleaseApprover != "read-quinn" || rep.ExportID != "audit-2027" {
		t.Fatalf("release: to %q approved by %q, export %q", rep.ReleaseTo, rep.ReleaseApprover, rep.ExportID)
	}
	t.Logf("records opened %d, withheld %d, leaves %d", rep.Opened, rep.Withheld, rep.Leaves)

	// The reader's tool refuses a controller part that carries a file of the opener's part, naming it.
	part["logs/node-1/keys/0.key"] = []byte("AAAA\n")
	if _, err := objects.AssembleExport(r.fleet.ID, "audit-2027", ans, stmt, part); err == nil {
		t.Fatal("a log file in the controller's part was merged")
	}
}

// A T2 export without a read approval is refused before anything is logged or opened.
func TestExportNeedsReadApproval(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	req, reqB := r.exportRequest("audit-2027")
	_, code, rel := r.export(o, req, reqB, false)
	if code != 422 || rel["code"] != "read_second_approver" || len(o.own) != 0 {
		t.Fatalf("no approval: %d %v, %d own leaves", code, rel, len(o.own))
	}
}

// runExport takes one export through to a verified bundle report.
func (r *rig) runExport(req *objects.ExportRequest, reqB []byte) *objects.AuditReport {
	r.t.Helper()
	return r.runExportWith(req, reqB, true)
}

// runExportWith is runExport, with or without the read approver's signature.
func (r *rig) runExportWith(req *objects.ExportRequest, reqB []byte, approve bool) *objects.AuditReport {
	r.t.Helper()
	o := r.opener()
	id, code, rel := r.exportAs(o, req, reqB, approve, true)
	if code != 202 {
		r.t.Fatalf("receipt: %d %v", code, rel)
	}
	// Concurrent first fetches write one export leaf; a second one would make the bundle fail (export_mismatch).
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); r.get("/reads/" + id + "/export") }()
	}
	wg.Wait()
	led := r.srv.Ledger.(*ctllog.Ledger)
	note, err := led.Checkpoint()
	if err != nil {
		r.t.Fatal(err)
	}
	if err := led.Publish(cosign(note, now-10)); err != nil {
		r.t.Fatal(err)
	}
	code, got := r.get("/reads/" + id + "/export")
	if code != 200 {
		r.t.Fatalf("export: %d %v", code, got)
	}
	stmt, ans, err := objects.OpenAnswer(r.answer, r.fleet.ID, id, b64d(r.t, got["answer"]))
	if err != nil {
		r.t.Fatal(err)
	}
	part := map[string][]byte{}
	for p, v := range got["files"].(map[string]any) {
		part[p] = b64d(r.t, v)
	}
	files, err := objects.AssembleExport(r.fleet.ID, req.ExportID, ans, stmt, part)
	if err != nil {
		r.t.Fatal(err)
	}
	fsys := fstest.MapFS{}
	for p, b := range files {
		fsys[p] = &fstest.MapFile{Data: b}
	}
	rep, err := objects.VerifyAuditorBundle(fsys, vecgen.DemoGenesis())
	if err != nil {
		r.t.Fatalf("bundle: %v", err)
	}
	return rep
}

// A filtered export (SPEC-formats 10.7.1) releases keys for one principal's records only, and verifies.
func TestFilteredExportThroughTheOpener(t *testing.T) {
	r := newRig(t)
	req, _ := r.exportRequest("audit-alice")
	req.Filter = "alice"
	reqB, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	all := newRig(t).runExport(r.exportRequest("audit-all"))
	rep := r.runExport(req, reqB)
	if rep.Filter != "alice" || rep.FilterOpened == 0 || rep.FilterOpened >= all.FilterOpened {
		t.Fatalf("filtered: %q opened %d of %d leaves; unfiltered opened %d", rep.Filter, rep.FilterOpened,
			rep.FilterLeaves, all.FilterOpened)
	}
	t.Logf("alice: %d of %d node records opened; unfiltered %d", rep.FilterOpened, rep.FilterLeaves, all.FilterOpened)
}

// Red team 2026-12-12: a re-fetch hands out the release frozen at its first checkpoint (RT-1), with keys for the
// export's own ctl leaves only (RT-2); the generic answer route refuses an export (RT-3); an export_id is used once
// (RT-8).
func TestExportReleaseFrozenAndScoped(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	req, reqB := r.exportRequest("audit-2027")
	id, code, rel := r.export(o, req, reqB, true)
	if code != 202 {
		t.Fatalf("receipt: %d %v", code, rel)
	}
	if code, got := r.get("/reads/" + id + "/answer"); code != 409 {
		t.Fatalf("RT-3: the answer route gave an export: %d %v", code, got)
	}
	r.get("/reads/" + id + "/export")
	led := r.srv.Ledger.(*ctllog.Ledger)
	publish := func() {
		note, err := led.Checkpoint()
		if err != nil {
			t.Fatal(err)
		}
		if err := led.Publish(cosign(note, now-10)); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	_, first := r.get("/reads/" + id + "/export")
	keys := 0
	for p := range first["files"].(map[string]any) {
		if strings.HasPrefix(p, "release/ctl/keys/") {
			keys++
		}
	}
	if keys != 2 {
		t.Fatalf("RT-2: release keys %d, want 2 (this read and this export)", keys)
	}
	r.readWithOpener(o, "t1") // another reader's read lands in ctl after the export
	publish()
	code, again := r.get("/reads/" + id + "/export")
	a, _ := json.Marshal(first["files"])
	b, _ := json.Marshal(again["files"])
	if code != 200 || string(a) != string(b) {
		t.Fatalf("RT-1: the re-fetched release changed (%d)", code)
	}
	body, _ := json.Marshal(map[string]string{"request": vecgen.B64(reqB), "reason": vecgen.B64([]byte("again"))})
	if code, got := r.post("/reads/exports", body); code != 400 {
		t.Fatalf("RT-8: a logged export_id was offered again: %d %v", code, got)
	}
}

// SPEC-formats 10.5: an auth_ok whose certificate is still valid when the bundle is made stays sealed, with every
// record of its session; the statement counts them and the bundle verifies (red team RT-5 counts them again).
func TestExportWithholdsValidCertificate(t *testing.T) {
	r := newRigDemo(t, 15*time.Second, false, vecgen.DemoOpts{CertBefore: uint64(now + 86400)})
	req, reqB := r.exportRequest("audit-2027")
	rep := r.runExport(req, reqB)
	all := newRig(t).runExport(newRig(t).exportRequest("audit-all"))
	if rep.Withheld == 0 || rep.Opened+rep.Withheld != all.Opened {
		t.Fatalf("withheld %d, opened %d; with an expired certificate %d opened", rep.Withheld, rep.Opened, all.Opened)
	}
	t.Logf("withheld %d of %d records", rep.Withheld, all.Opened)
}

// An export cut at an older cosigned ctl size, one the opener never synced as its newest: the opener fetches that
// checkpoint (checkpoint_of), checks it against its own leaves, and the bundle verifies.
func TestExportAtAnOlderCheckpoint(t *testing.T) {
	r := newRig(t)
	cps := r.fleet.CheckpointList("ctl")
	if len(cps) < 2 {
		t.Fatalf("the demo ctl log has %d checkpoints; this test needs two", len(cps))
	}
	req, _ := r.exportRequest("audit-older")
	req.Logs[0].Size = cps[0].Size
	reqB, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	rep := r.runExport(req, reqB)
	if rep.Newest[0].Size != cps[0].Size || rep.Newest[0].Newest <= cps[0].Size {
		t.Fatalf("ctl exported at %d, newest %d; want %d and newer", rep.Newest[0].Size, rep.Newest[0].Newest, cps[0].Size)
	}
}

// Another reader's read inside the release stretch ships sealed; a release that keys it anyway is refused as a
// disclosure (RT-2; approvals may be keyed, reads may not).
func TestReleaseKeepsOtherReadsSealed(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	req, reqB := r.exportRequest("audit-2027")
	id, code, rel := r.export(o, req, reqB, true)
	if code != 202 {
		t.Fatalf("receipt: %d %v", code, rel)
	}
	r.readWithOpener(o, "t1") // lands in ctl between this export's read and its export leaf
	r.get("/reads/" + id + "/export")
	led := r.srv.Ledger.(*ctllog.Ledger)
	note, err := led.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if err := led.Publish(cosign(note, now-10)); err != nil {
		t.Fatal(err)
	}
	code, got := r.get("/reads/" + id + "/export")
	if code != 200 {
		t.Fatalf("export: %d %v", code, got)
	}
	stmt, ans, err := objects.OpenAnswer(r.answer, r.fleet.ID, id, b64d(t, got["answer"]))
	if err != nil {
		t.Fatal(err)
	}
	part := map[string][]byte{}
	var sealedIdx []uint64
	for p, v := range got["files"].(map[string]any) {
		part[p] = b64d(t, v)
	}
	for p, b := range part {
		if n, ok := strings.CutPrefix(p, "release/ctl/leaves/"); ok && !objects.EpochLeaf(b) {
			n = strings.TrimSuffix(n, ".json")
			if part["release/ctl/keys/"+n+".key"] == nil {
				i, _ := strconv.ParseUint(n, 10, 64)
				sealedIdx = append(sealedIdx, i)
			}
		}
	}
	if len(sealedIdx) != 1 {
		t.Fatalf("sealed release records %v, want the other reader's read only", sealedIdx)
	}
	verify := func(part map[string][]byte) error {
		files, err := objects.AssembleExport(r.fleet.ID, "audit-2027", ans, stmt, part)
		if err != nil {
			return err
		}
		fsys := fstest.MapFS{}
		for p, b := range files {
			fsys[p] = &fstest.MapFile{Data: b}
		}
		_, err = objects.VerifyAuditorBundle(fsys, vecgen.DemoGenesis())
		return err
	}
	if err := verify(part); err != nil {
		t.Fatalf("as released: %v", err)
	}
	n := strconv.FormatUint(sealedIdx[0], 10)
	part["release/ctl/keys/"+n+".key"] = []byte(vecgen.B64(led.LeafKey(r.fleet.ID, sealedIdx[0])) + "\n")
	if err := verify(part); err == nil || err.Error() != "auditor_bundle_invalid" {
		t.Fatalf("another reader's read keyed in the release: %v, want auditor_bundle_invalid", err)
	}
}

// A fleet whose root-signed manifest waives the second person exports without a read approver, and the verdict says
// so (10.6.1, operator decision 2026-12-12: required by default, waivable by policy, stated in every verdict).
func TestExportWaivedReadApproval(t *testing.T) {
	r := newRigDemo(t, 15*time.Second, false, vecgen.DemoOpts{WaiveReadApproval: true})
	req, reqB := r.exportRequest("audit-2027")
	rep := r.runExportWith(req, reqB, false)
	if rep.ReleaseApprover != "" || rep.ReleaseTier != "t2" {
		t.Fatalf("approver %q tier %q", rep.ReleaseApprover, rep.ReleaseTier)
	}
	stated := false
	for _, n := range rep.Notes {
		stated = stated || strings.Contains(n, "waives the second person")
	}
	if !stated {
		t.Fatalf("the waiver is not stated: %v", rep.Notes)
	}
}

// V5: a bastion log leaves the fleet through the opener like a node's: synced, verified, opened and released, and the
// bundle verifies offline with the bastion's records opened. bst-ovh sorts before ctl.
func TestExportCarriesABastionLog(t *testing.T) {
	r := newRigDemo(t, 15*time.Second, false, vecgen.DemoOpts{BastionLog: true})
	req, reqB := r.exportRequest("audit-bastion")
	if req.Logs[0].Log != "bst-ovh" {
		t.Fatalf("request logs: %+v", req.Logs)
	}
	rep := r.runExport(req, reqB)
	if len(rep.Bastions) != 1 || rep.Bastions[0].Lines != 10 || rep.Bastions[0].Sealed != 0 ||
		rep.Bastions[0].Suppressed != 51 {
		t.Fatalf("bastion report: %+v", rep.Bastions)
	}
}
