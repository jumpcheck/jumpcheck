package objects

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Export through an opener (SPEC-formats 10.7.2, SPEC-opener 4.1; draft 8 J3).
const (
	TypExportFiles = "jumpcheck-export-files-v1"
	// ExportLeavesMax bounds the leaves of one export, summed over its logs, so the sealed answer stays under its cap.
	ExportLeavesMax = 32768
)

// ExportRequest is the export request of section 10.7 step 1: what the reader receipts before anything is opened.
type ExportRequest struct {
	ExportID string
	Filter   string // a local principal, or empty
	Logs     []LogSize
}

// ParseExportRequest reads the query bytes of an export read. They must be the JCS-S encoding of the request, with
// logs sorted by name, exactly as the bundle's statement will reproduce them (the auditor recomputes the digest).
func ParseExportRequest(b []byte) (*ExportRequest, error) {
	v, err := jcss.Parse(b, jcss.Options{MaxBytes: 65536})
	if err != nil {
		return nil, reason.New(reason.ReceiptMismatch)
	}
	s := schema{
		{"export_id", true, idV()},
		{"filter", false, objV(schema{{"principal", true, strV(jcss.DefaultStr, rePrinc.MatchString)}})},
		{"logs", true, arrayV(1, 64, objV(schema{{"log", true, sealedLogV}, {"size", true, uintIn(1, jcss.MaxInt)}}))},
	}
	if err := s.members(v); err != nil {
		return nil, reason.New(reason.ReceiptMismatch)
	}
	r := &ExportRequest{ExportID: str(v, "export_id")}
	if f, ok := v.Get("filter"); ok {
		r.Filter = str(f, "principal")
	}
	l, _ := v.Get("logs")
	var total uint64
	for i := range l.Arr {
		ls := LogSize{Log: str(&l.Arr[i], "log"), Size: uint64(num(&l.Arr[i], "size"))}
		if i > 0 && ls.Log <= r.Logs[i-1].Log {
			return nil, reason.New(reason.ReceiptMismatch)
		}
		ls.Newest = ls.Size
		r.Logs = append(r.Logs, ls)
		total += ls.Size
	}
	if total > ExportLeavesMax {
		return nil, reason.New(reason.SizeExceeded)
	}
	if enc, err := r.Encode(); err != nil || !bytes.Equal(enc, b) {
		return nil, reason.New(reason.ReceiptMismatch)
	}
	return r, nil
}

// Encode is the request's JCS-S bytes.
func (r *ExportRequest) Encode() ([]byte, error) {
	logs := make([]any, len(r.Logs))
	for i, l := range r.Logs {
		logs[i] = jcss.Obj{"log": l.Log, "size": int64(l.Size)}
	}
	o := jcss.Obj{"export_id": r.ExportID, "logs": logs}
	if r.Filter != "" {
		o["filter"] = jcss.Obj{"principal": r.Filter}
	}
	return jcss.Encode(o)
}

// EncodeExportFiles is the sealed part of a bundle made through an opener (10.7.2): statement.json and the log files.
func EncodeExportFiles(fleet, exportID string, files map[string][]byte) ([]byte, error) {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	fo := make([]any, 0, len(paths))
	for _, p := range paths {
		if !ExportFilePath(p) || len(p) > jcss.DefaultStr {
			return nil, reason.New(reason.AuditorBundleInvalid)
		}
		fo = append(fo, jcss.Obj{"path": p, "data": base64.StdEncoding.EncodeToString(files[p])})
	}
	return jcss.Encode(jcss.Obj{"v": int64(1), "typ": TypExportFiles, "fleet": fleet, "export_id": exportID, "files": fo})
}

// ExportFilePath reports whether a path may be in the sealed part: statement.json or a file under logs/.
func ExportFilePath(p string) bool {
	return p == "statement.json" || strings.HasPrefix(p, "logs/") && bundlePath(p)
}

// bundlePath is a clean relative bundle path of at most 128 characters: no "..", no empty or dot segment, no
// backslash, so a tool that writes the bundle to disk stays inside its directory (RT-10).
func bundlePath(p string) bool {
	return len(p) <= jcss.DefaultStr && fs.ValidPath(p) && !strings.Contains(p, `\`) && p != "."
}

// controllerPath is a path the controller's part may hold (10.7.2).
func controllerPath(p string) bool {
	if !bundlePath(p) {
		return false
	}
	for _, d := range []string{"manifests/", "topologies/", "bundles/", "readers/", "release/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// Filter selects the records of one local principal for a filtered bundle (10.7.1), in log then index order.
type Filter struct {
	principal string
	s         selection
}

// NewFilter is the filter for principal against the fleet's accepted manifests.
func NewFilter(st *FleetState, principal string) *Filter {
	return &Filter{principal: principal, s: newSelection(st)}
}

// Take reports whether an opened record of log is the principal's. Feed every opened record of a log in order.
func (f *Filter) Take(log string, r *Record) bool { return f.s.take(log, r, f.principal) }

// AuthStillValid reports whether an auth_ok's certificate is still valid at created (plus skew): such a record's
// leaf key must not leave the fleet in an auditor bundle (section 10.5).
func AuthStillValid(r *Record, created int64) bool {
	c, err := ParseCert(b64(r.V, "cert"), true)
	// In uint64: a valid_before past 2^63 must not wrap to the past (red team RT-6).
	return err != nil || created < 0 || c.Before+auditorSkew > uint64(created) || c.Before > c.Before+auditorSkew
}

// EpochLeaf reports whether a stored leaf is an epoch leaf (it carries ekc): it seals no record and has no leaf key.
func EpochLeaf(stored []byte) bool {
	v, err := jcss.Parse(stored, jcss.Options{MaxBytes: LeafCap})
	if err != nil {
		return false
	}
	_, ok := v.Get("ekc")
	return ok
}

// History returns the accepted manifests, oldest first; one that does not parse is left out.
func (st *FleetState) History() []*Manifest {
	var out []*Manifest
	for _, p := range st.Manifests {
		if m, err := ParseManifest(p); err == nil {
			out = append(out, m)
		}
	}
	return out
}

// AssembleExport is the reader's tool (SPEC-formats 10.7.2): it merges the opener's sealed part (the opened answer
// bytes and statement) with the controller's part, refusing a duplicate path or a file in the wrong part by name,
// writes SHA256SUMS over the content and adds release/answer.json. The result is a bundle to verify, not yet trusted.
func AssembleExport(fleet, exportID string, answer, statement []byte, part map[string][]byte) (map[string][]byte, error) {
	v, err := jcss.Parse(answer, jcss.Options{MaxBytes: AnswerMax})
	if err != nil || str(v, "typ") != TypExportFiles || num(v, "v") != 1 || str(v, "fleet") != fleet ||
		str(v, "export_id") != exportID {
		return nil, reason.New(reason.AuditorBundleInvalid)
	}
	fv, ok := v.Get("files")
	if !ok || fv.Kind != jcss.Array {
		return nil, reason.New(reason.AuditorBundleInvalid)
	}
	out := map[string][]byte{}
	prev := ""
	for i := range fv.Arr {
		p := str(&fv.Arr[i], "path")
		b, err := base64.StdEncoding.Strict().DecodeString(str(&fv.Arr[i], "data"))
		if err != nil || !ExportFilePath(p) || len(fv.Arr[i].Obj) != 2 {
			return nil, assembleErr("the opener's part holds %s", p)
		}
		if p <= prev {
			return nil, assembleErr("the opener's part lists %s out of order or twice", p)
		}
		prev, out[p] = p, b
	}
	if out["statement.json"] == nil {
		return nil, assembleErr("the opener's part has no statement.json")
	}
	for p, b := range part {
		switch {
		case !controllerPath(p) || p == "release/answer.json" || p == "release/SHA256SUMS":
			return nil, assembleErr("the controller's part holds %s, which is not its to send", p)
		case out[p] != nil:
			return nil, assembleErr("%s is in both parts", p)
		}
		out[p] = b
	}
	var paths []string
	for p := range out {
		if !strings.HasPrefix(p, "release/") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var sb strings.Builder
	for _, p := range paths {
		h := sha256.Sum256(out[p])
		sb.WriteString(hex.EncodeToString(h[:]) + "  " + p + "\n")
	}
	out["SHA256SUMS"] = []byte(sb.String())
	out["release/answer.json"] = statement
	sb.Reset()
	paths = paths[:0]
	for p := range out {
		if strings.HasPrefix(p, "release/") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		h := sha256.Sum256(out[p])
		sb.WriteString(hex.EncodeToString(h[:]) + "  " + p + "\n")
	}
	out["release/SHA256SUMS"] = []byte(sb.String())
	return out, nil
}

// AssembleError is a refusal of the reader's merge that names the file (auditor_bundle_invalid).
type AssembleError struct{ Detail string }

func (e *AssembleError) Error() string { return reason.AuditorBundleInvalid + ": " + e.Detail }

func assembleErr(format string, a ...any) error {
	return &AssembleError{Detail: fmt.Sprintf(format, a...)}
}
