package opener

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing/fstest"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// The controller's part of an export (SPEC-opener 4.1, op export_files): chains, node bundles and reader holders.
var (
	reChainFile  = regexp.MustCompile(`^(manifests|topologies)/([0-9]{4,})\.json(\.sig(\.[0-9]+)?)?$`)
	reBundleFile = regexp.MustCompile(`^bundles/[a-z0-9][a-z0-9-]{0,62}/[0-9]+\.json$`)
	reReaderFile = regexp.MustCompile(`^readers/([a-z0-9][a-z0-9._-]{0,63})\.json$`)
)

// export answers an export read: an auditor bundle, steps 4 to 8 of SPEC-opener 4.1. The record has passed its
// receipt and read approval checks (OpenRead, step 3).
func (o *Opener) export(ctx context.Context, j Job, rec *objects.Record, own ownOpening, resumed, covered bool) ([]byte,
	*Refusal, error) {
	// 4. The export request is the one the reader receipted and the read approver approved.
	if objects.Digest(j.Query) != str(rec.V, "query_hash") {
		return nil, refuse(reason.ReceiptMismatch, "the query bytes are not the ones the receipt covers"), nil
	}
	req, err := objects.ParseExportRequest(j.Query)
	if err != nil {
		if reason.Of(err) == reason.SizeExceeded {
			return nil, refuse(reason.SizeExceeded, "the export spans more than 32768 leaves; export fewer logs at once"), nil
		}
		return nil, refuse(reason.ReceiptMismatch, "the query is not an export request in its canonical form"), nil
	}
	logs := setOf(rec.V, "logs")
	var names []string
	var top uint64
	for _, l := range req.Logs {
		names = append(names, l.Log)
		top = max(top, l.Size)
		if objects.OpenerID(l.Log) && l.Log != o.cfg.ID {
			return nil, refuse(reason.FieldInvalid, "this opener exports its own log only, not "+l.Log), nil
		}
	}
	if req.ExportID != str(rec.V, "export_id") || strings.Join(names, ",") != strings.Join(logs, ",") ||
		num(rec.V, "from_idx") != 0 || num(rec.V, "to_idx") != int64(top)-1 || str(rec.V, "tier") != "t2" {
		return nil, refuse(reason.ReceiptMismatch, "the export request's id, logs or range differ from the receipt's"), nil
	}
	if strings.Join(names, ",") == "ctl" {
		return nil, refuse(reason.FieldInvalid, "a ctl-only bundle is made by the controller, not an opener"), nil
	}
	// The release continues the bundle's ctl log (RT-7). Not names[0]: a bastion log (bst-...) or a node id may sort
	// before ctl.
	if !slices.Contains(names, "ctl") {
		return nil, refuse(reason.FieldInvalid, "an auditor bundle holds the ctl log; add it"), nil
	}
	answerKey, err := receiptAnswerKey(j.Receipt)
	if err != nil {
		return nil, refuse(reason.ReceiptMismatch, "the receipt names no answer key"), nil
	}
	// 5. The opening.
	own, ref, err := o.opening(ctx, j, logs, 0, int64(top)-1, own, resumed, covered)
	if ref != nil || err != nil {
		return nil, ref, err
	}
	// 6. Every log synced and verified to at least its requested size, which must be the size of a cosigned
	// checkpoint this opener verified: a bundle is never cut at an uncovered size.
	for _, l := range req.Logs {
		if err := o.syncLog(ctx, l.Log); err != nil {
			if reason.Of(err) == "" {
				return nil, nil, err
			}
			return nil, refuse(reason.Of(err), "log "+l.Log+" did not verify: "+err.Error()), nil
		}
		m := o.mirrors[l.Log]
		if m != nil && m.head != nil && m.notes[l.Size] == nil && l.Size <= m.head.Size {
			if err := o.olderCheckpoint(ctx, m, l.Log, l.Size); err != nil && reason.Of(err) == "" {
				return nil, nil, err
			}
		}
		if m == nil || m.head == nil || m.notes[l.Size] == nil {
			have := uint64(0)
			if m != nil && m.head != nil {
				have = m.head.Size
			}
			return nil, refuse(reason.LeafMissing, fmt.Sprintf("log %s: the opener verified no checkpoint of size %d "+
				"(its newest is %d); ask for the size of a cosigned checkpoint", l.Log, l.Size, have)), nil
		}
	}
	var part struct {
		Files map[string][]byte `json:"files"`
	}
	if err := o.call(ctx, "export_files", map[string]any{"request_id": j.RequestID}, &part); err != nil {
		if reason.Of(err) == "" {
			return nil, nil, err
		}
		return nil, refuse(reason.Of(err), "the controller's part of the bundle: "+err.Error()), nil
	}
	est := 0 // the answer's size before anything is decrypted (RT-9)
	for _, l := range req.Logs {
		for _, b := range o.mirrors[l.Log].leaves[:l.Size] {
			est += (len(b)+2)/3*4 + 128
		}
	}
	if est > objects.AnswerMax {
		return nil, refuse(reason.SizeExceeded, "the bundle would be over the 16 MiB answer cap; export fewer logs "+
			"or smaller sizes at once"), nil
	}
	if ref := o.checkPart(part.Files, names); ref != nil {
		return nil, ref, nil
	}
	// 7. Open everything, release what may leave, write the content and verify it before signing.
	created := o.now()
	var filter *objects.Filter
	if req.Filter != "" {
		filter = objects.NewFilter(o.st, req.Filter)
	}
	sealedPart := map[string][]byte{}
	withheld := 0
	var stmtLogs, newest []any
	for _, l := range req.Logs {
		m := o.mirrors[l.Log]
		dir := "logs/" + l.Log + "/"
		for i := uint64(0); i < l.Size; i++ {
			sealedPart[dir+"leaves/"+strconv.FormatUint(i, 10)+".json"] = m.leaves[i]
		}
		sealedPart[dir+"checkpoints/"+strconv.FormatUint(l.Size, 10)+".txt"] = m.notes[l.Size]
		stmtLogs = append(stmtLogs, jcss.Obj{"log": l.Log, "size": int64(l.Size)})
		newest = append(newest, jcss.Obj{"log": l.Log, "size": int64(m.head.Size)})
		if objects.OpenerID(l.Log) {
			continue // an opener log is in clear
		}
		recs, err := o.openRange(ctx, l.Log, 0, int64(l.Size)-1)
		if err != nil {
			if reason.Of(err) == "" {
				return nil, nil, err
			}
			return nil, refuse(reason.Of(err), "log "+l.Log+": "+err.Error()), nil
		}
		idx := make([]int64, 0, len(recs))
		for i := range recs {
			idx = append(idx, i)
		}
		sort.Slice(idx, func(a, b int) bool { return idx[a] < idx[b] })
		held := map[string]bool{} // sessions whose auth_ok is withheld (10.5)
		for _, i := range idx {
			r := recs[i].rec
			if filter != nil && !filter.Take(l.Log, r) {
				continue
			}
			if sid := str(r.V, "sid"); r.Kind == "auth_ok" && objects.AuthStillValid(r, created) {
				held[sid], withheld = true, withheld+1
				continue
			} else if sid != "" && held[sid] {
				withheld++
				continue
			}
			sealedPart[dir+"keys/"+strconv.FormatInt(i, 10)+".key"] =
				[]byte(base64.StdEncoding.EncodeToString(recs[i].key) + "\n")
		}
	}
	stmt := jcss.Obj{"v": 1, "typ": objects.TypAuditorBundle, "fleet": o.cfg.Fleet, "genesis": o.cfg.Genesis,
		"export_id": req.ExportID, "created": created, "logs": stmtLogs, "withheld": withheld, "newest": newest}
	if req.Filter != "" {
		stmt["filter"] = jcss.Obj{"principal": req.Filter}
	}
	sb, err := jcss.Encode(stmt)
	if err != nil {
		return nil, nil, err
	}
	sealedPart["statement.json"] = sb
	all := fstest.MapFS{}
	for p, b := range part.Files {
		all[p] = &fstest.MapFile{Data: b}
	}
	for p, b := range sealedPart {
		all[p] = &fstest.MapFile{Data: b}
	}
	sums := SumsOf(all)
	all["SHA256SUMS"] = &fstest.MapFile{Data: sums}
	if _, err := objects.VerifyAuditorBundleWith(all, o.cfg.Genesis, objects.AuditOptions{ContentOnly: true}); err != nil {
		var ae *objects.AuditError
		step := ""
		if e, ok := err.(*objects.AuditError); ok {
			ae = e
			step = fmt.Sprintf(" at step %d (%s)", ae.Step, ae.Path)
		}
		return nil, refuse(reason.AuditorBundleInvalid, "the bundle this opener would sign does not verify"+step+": "+
			err.Error()), nil
	}
	// 8. The answer statement over SHA256SUMS, sealed with the export files, the answer leaf, sent.
	ans, err := objects.EncodeExportFiles(o.cfg.Fleet, req.ExportID, sealedPart)
	if err != nil {
		return nil, nil, err
	}
	if len(ans) > objects.AnswerMax {
		return nil, refuse(reason.SizeExceeded, "the bundle is over the answer cap; export fewer logs at once"), nil
	}
	ai := int64(len(o.own))
	sp, err := jcss.Encode(jcss.Obj{"v": 1, "typ": objects.NSAnswer, "fleet": o.cfg.Fleet, "request_id": j.RequestID,
		"receipt": objects.Digest(j.Receipt), "log": o.cfg.ID, "opening": own.idx, "answer_idx": ai,
		"answer": objects.Digest(sums), "size": len(sums), "time": o.now()})
	if err != nil {
		return nil, nil, err
	}
	sig, err := sshsig.Sign(o.cfg.Key, objects.NSAnswer, sp)
	if err != nil {
		return nil, nil, err
	}
	sealed, err := objects.SealAnswer(answerKey, o.cfg.Fleet, j.RequestID, envelope.Encode(sp, sig), ans)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Join(o.cfg.StateDir, sealedD), 0o700); err != nil {
		return nil, nil, err
	}
	if err := writeAtomic(o.sealedPath(j.RequestID), sealed); err != nil {
		return nil, nil, err
	}
	keys := 0
	for p := range sealedPart {
		if strings.HasSuffix(p, ".key") {
			keys++
		}
	}
	if got, err := o.writeOwn(jcss.Obj{"v": 1, "kind": "answer", "t": o.now(), "opening": own.idx,
		"answer": objects.Digest(sums), "size": len(sums), "leaves": keys}); err != nil {
		return nil, nil, err
	} else if got != ai {
		return nil, nil, fmt.Errorf("opener: answer leaf at %d, statement says %d", got, ai)
	}
	if err := o.flush(ctx); err != nil {
		return nil, nil, err
	}
	return sealed, nil, nil
}

// olderCheckpoint fetches a published checkpoint below the opener's newest head and keeps it when it verifies (its
// witness quorum under the manifest) and its root is that of the opener's own first size leaves: an export may be
// cut at a size the opener never synced as newest. A refusal leaves it out; the caller then refuses leaf_missing.
func (o *Opener) olderCheckpoint(ctx context.Context, m *mirror, log string, size uint64) error {
	var out struct {
		Checkpoint []byte `json:"checkpoint"`
	}
	if err := o.call(ctx, "checkpoint_of", map[string]any{"log": log, "size": size}, &out); err != nil {
		var f *Fault
		if errors.As(err, &f) && f.Status == http.StatusNotFound {
			return reason.New(reason.LeafMissing)
		}
		return err
	}
	st := *o.st
	st.Now = o.now()
	cp, _, err := objects.VerifyCheckpoint(&st, objects.Heads{}, out.Checkpoint, nil)
	if err != nil {
		return err
	}
	if cp.Log != log || cp.Size != size || size > uint64(len(m.hashes)) || merkle.Root(m.hashes[:size]) != cp.Root {
		return reason.New(reason.InclusionInvalid)
	}
	m.notes[size] = out.Checkpoint
	return nil
}

// checkPart checks the controller's part of an export against what this opener verified itself (SPEC-opener 4.1
// step 6): the chains are its own, byte for byte, the reader holders are kept readers, and nothing else is there.
func (o *Opener) checkPart(files map[string][]byte, logs []string) *Refusal {
	chain := map[string][][]byte{"manifests": o.st.Manifests, "topologies": o.st.Topologies}
	seen := map[string]int{}
	for p, b := range files {
		switch {
		case reChainFile.MatchString(p):
			m := reChainFile.FindStringSubmatch(p)
			if m[3] != "" {
				continue // a signature file: checked by the verification of step 7
			}
			n, _ := strconv.Atoi(m[2])
			c := chain[m[1]]
			if fmt.Sprintf("%04d", n) != m[2] { // one spelling per serial, or a count could hide one (RT-4)
				return refuse(reason.AuditorBundleInvalid, p+" is not the canonical name of its serial")
			}
			if n < 1 || n > len(c) || string(c[n-1]) != string(b) {
				return refuse(reason.OpeningUnlogged, p+" is not the "+m[1]+" this opener verified")
			}
			seen[m[1]]++
		case reBundleFile.MatchString(p):
			if !slices.Contains(logs, strings.Split(p, "/")[1]) { // only the bundles of exported logs (RT-12)
				return refuse(reason.AuditorBundleInvalid, p+" is the bundle of a log this export does not hold")
			}
		case reReaderFile.MatchString(p):
			h, err := objects.VerifyHolderKept(o.st, b)
			if err != nil || h.Kind != "reader" || "readers/"+h.Principal+".json" != p {
				return refuse(reason.OpeningUnlogged, p+" is not a kept reader holder of this fleet")
			}
		default:
			return refuse(reason.AuditorBundleInvalid, "the controller's part holds "+p+", which is not its to send")
		}
	}
	for name, c := range chain {
		if seen[name] != len(c) {
			return refuse(reason.OpeningUnlogged, "the controller's part does not hold the whole "+name+" chain")
		}
	}
	return nil
}

// SumsOf is SHA256SUMS over every file of a bundle except README.md and release/ (SPEC-formats 10.7), sorted by
// path: what the reader's tool writes again over both parts.
func SumsOf(files fstest.MapFS) []byte {
	var paths []string
	for p := range files {
		if p != "SHA256SUMS" && p != "README.md" && !strings.HasPrefix(p, "release/") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var b strings.Builder
	for _, p := range paths {
		h := sha256.Sum256(files[p].Data)
		b.WriteString(hex.EncodeToString(h[:]) + "  " + p + "\n")
	}
	return []byte(b.String())
}
