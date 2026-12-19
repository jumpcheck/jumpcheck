// Command jumpcheck-verify checks jumpcheck evidence offline. Its first subcommand verifies an auditor bundle
// (SPEC-formats section 10.7) against the genesis digest the auditor pinned out of band:
//
//	jumpcheck-verify bundle -genesis sha256:<hex> DIR
//
// It prints the verdict, the quorum statement of every checkpoint, and the access ledger decoded from the verified
// leaves. The second checks a reader's held read receipts against such a bundle (section 10.6, Q16):
//
//	jumpcheck-verify receipts -genesis sha256:<hex> -bundle DIR [-now UNIX] RECEIPT...
//
// Each receipt is accepted as logged when a verified evidence_read leaf carries exactly its bytes, or as pending when
// it is younger than the checkpoint interval plus skew; otherwise receipt_unlogged. A refused bundle prints the reason
// code, then where it failed (section 17.6): the step of section 10.7, the file, the log and the record. -progress
// writes one line per step to stderr as it runs. Exit status: 0 accept (every receipt), 1 refusal, 2 usage or I/O
// error.
//
// The third lists a fleet's calendar: every date on which something signed in a fleet directory (the same layout)
// stops working, what stops with it and which role renews it, verified from the pinned genesis:
//
//	jumpcheck-verify calendar -genesis sha256:<hex> [-now UNIX] [-warn 60,30,7] [-json] DIR
//
// For monitoring, its exit status is 0 when nothing falls within the largest -warn threshold, 3 when something does,
// 4 when something has expired, 1 when the directory does not verify and 2 on usage or I/O errors.
//
// The fourth checks a node's log directory as the node wrote it, with the log's public key alone:
//
//	jumpcheck-verify log -vkey <the node's log_vkey from the topology> DIR
//
// It names the first bad line, missing indices and leaves cut off below a checkpoint (O4, L9). Exit status 0, 1, 2.
//
// The fifth checks exported OCSF records (section 14) against an auditor bundle verified from the pinned genesis:
//
//	jumpcheck-verify record -genesis sha256:<hex> -bundle DIR RECORDS.jsonl...
//
// A record with its leaf key is compared by value with the mapping of the opened leaf; one without (every t1
// record) proves existence and position only, and the tool says so. Exit status 0, 1, 2.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// pinMismatch says what a refused pin means (UX run U12): which group of four, as read aloud, is the first to
// differ, and that group of both; never the bundle's whole digest, which must not be copied as the pin.
func pinMismatch(w io.Writer, dir, pin string) {
	fmt.Fprintln(w, "This bundle is for a different fleet than the genesis you pinned, or your pin is wrong.")
	norm := func(d string) string {
		return strings.TrimPrefix(strings.ToLower(strings.ReplaceAll(d, " ", "")), "sha256:")
	}
	mine := norm(pin)
	if g1, err := os.ReadFile(filepath.Join(dir, "manifests", "0001.json")); err == nil && len(mine) == 64 {
		theirs := norm(objects.Digest(g1))
		for i := 0; i < 64; i += 4 {
			if mine[i:i+4] != theirs[i:i+4] {
				fmt.Fprintf(w, "Group %d of 16 is the first to differ: yours is %s, the bundle's is %s.\n", i/4+1,
					mine[i:i+4], theirs[i:i+4])
				break
			}
		}
	}
	fmt.Fprintln(w, "Only a match in all 16 groups counts. Do not copy the digest from the bundle: ask the fleet's "+
		"owner to read the pin to you again, by another channel.")
}

var usage = "usage: jumpcheck-verify bundle [-progress] -genesis sha256:<hex> DIR\n" +
	"       jumpcheck-verify receipts [-progress] -genesis sha256:<hex> -bundle DIR [-now UNIX] RECEIPT...\n" +
	"       jumpcheck-verify calendar -genesis sha256:<hex> [-now UNIX] [-warn 60,30,7] [-json] DIR\n" +
	"       jumpcheck-verify log -vkey <the node's log_vkey> DIR\n" +
	"       " + assembleUsage[len("usage: "):] + "\n" +
	"       " + configUsage[len("usage: "):]

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errOut io.Writer) int {
	if len(args) > 0 && args[0] == "calendar" {
		return runCalendar(args[1:], out, errOut)
	}
	if len(args) > 0 && args[0] == "log" {
		return runLog(args[1:], out, errOut)
	}
	if len(args) > 0 && args[0] == "record" {
		return runRecord(args[1:], out, errOut)
	}
	if len(args) > 0 && args[0] == "config" {
		return runConfig(args[1:], out, errOut)
	}
	if len(args) > 0 && args[0] == "connect" {
		return runConnect(args[1:], os.Stdin, out, errOut)
	}
	if len(args) > 0 && args[0] == "assemble" {
		return runAssemble(args[1:], out, errOut)
	}
	if len(args) == 0 || (args[0] != "bundle" && args[0] != "receipts") {
		fmt.Fprintln(errOut, usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(errOut)
	genesis := fs.String("genesis", "", "the genesis digest pinned out of band")
	bundle := fs.String("bundle", "", "the auditor bundle (receipts)")
	now := fs.Int64("now", time.Now().Unix(), "the time to judge receipt age at (receipts)")
	progress := fs.Bool("progress", false, "write one line per verification step to stderr")
	if fs.Parse(args[1:]) != nil || *genesis == "" {
		fmt.Fprintln(errOut, usage)
		return 2
	}
	dir, files := "", []string(nil)
	switch {
	case args[0] == "bundle" && fs.NArg() == 1 && *bundle == "":
		dir = fs.Arg(0)
	case args[0] == "receipts" && fs.NArg() >= 1 && *bundle != "":
		dir, files = *bundle, fs.Args()
	default:
		fmt.Fprintln(errOut, usage)
		return 2
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		fmt.Fprintln(errOut, "jumpcheck-verify: not a directory:", dir)
		return 2
	}
	var opts objects.AuditOptions
	if *progress {
		opts.Progress = func(e objects.AuditEvent) { progressLine(errOut, e) }
	}
	rep, err := objects.VerifyAuditorBundleWith(os.DirFS(dir), *genesis, opts)
	if err != nil {
		fmt.Fprintln(out, "refused:", err)
		var ae *objects.AuditError
		if errors.As(err, &ae) {
			fmt.Fprintln(out, "  "+where(ae.Located))
		}
		if ae != nil && ae.Code() == reason.GenesisMismatch {
			pinMismatch(out, dir, *genesis)
		}
		return 1
	}
	if args[0] == "bundle" {
		render(out, rep)
		return 0
	}
	code := 0
	for _, f := range files {
		held, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(errOut, "jumpcheck-verify:", err)
			return 2
		}
		state, until, err := rep.HeldState(held, *now)
		if err != nil {
			fmt.Fprintf(out, "%s: refused: %v\n", f, err)
			code = 1
			continue
		}
		if state == objects.ReceiptPending {
			fmt.Fprintf(out, "%s: accept, pending: no checkpoint in this bundle covers it yet; if still unlogged at %s it is receipt_unlogged\n", f, ts(until))
			continue
		}
		fmt.Fprintf(out, "%s: accept, logged\n", f)
	}
	return code
}

// where renders the location of a refusal: "step 2 of 6 (genesis and chains), file manifests/0001.json".
func where(l objects.Located) string {
	s := fmt.Sprintf("step %d of 6 (%s)", l.Step, objects.AuditSteps[l.Step])
	if l.Path != "" {
		s += ", file " + l.Path
	}
	if l.Log != "" {
		s += ", log " + l.Log
	}
	if l.Index >= 0 {
		s += fmt.Sprintf(", record %d", l.Index)
	}
	return s
}

// progressLine writes each passed step, and the start of each log in step 3.
func progressLine(w io.Writer, e objects.AuditEvent) {
	name := objects.AuditSteps[e.Step]
	switch {
	case e.Passed && e.Unit != "":
		fmt.Fprintf(w, "step %d (%s): passed, %d %s\n", e.Step, name, e.Done, e.Unit)
	case e.Passed:
		fmt.Fprintf(w, "step %d (%s): passed\n", e.Step, name)
	case e.Step == 3:
		fmt.Fprintf(w, "step %d (%s): log %s\n", e.Step, name, e.Log)
	}
}

func ts(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04:05Z") }

func render(w io.Writer, r *objects.AuditReport) {
	fmt.Fprintln(w, "accept")
	fmt.Fprintf(w, "fleet %s, genesis %s\n", r.Fleet, r.Genesis)
	fmt.Fprintf(w, "bundle made %s, export %s\n", ts(r.Created), r.ExportID)
	fmt.Fprintf(w, "chains: %s, %s\n", plural(r.Manifests, "manifest", "manifests"),
		plural(r.Topologies, "topology", "topologies")) // UX run U13
	fmt.Fprintf(w, "leaves: %d verified, %d opened\n", r.Leaves, r.Opened)
	if r.Filter != "" {
		fmt.Fprintf(w, "filtered to principal %s: %d of %d leaves opened, the others present sealed\n", r.Filter,
			r.FilterOpened, r.FilterLeaves)
		fmt.Fprintln(w, "  "+objects.FilterNote)
	}
	if r.Withheld > 0 { // 10.5, draft 8 J3
		noun := "records"
		if r.Withheld == 1 {
			noun = "record"
		}
		fmt.Fprintf(w, "withheld: %d %s sealed on purpose: a certificate was still valid when the bundle "+
			"was made, and a valid user signature must not leave the fleet\n", r.Withheld, noun)
	}
	if r.NewestStated {
		for _, l := range r.Newest {
			if l.Newest > l.Size {
				fmt.Fprintf(w, "log %s exported to size %d; its producer had a newer cosigned size %d\n", l.Log, l.Size,
					l.Newest)
			}
		}
	}
	fmt.Fprintln(w, "\ncheckpoints")
	for _, c := range r.Checkpoints {
		line := fmt.Sprintf("  %-8s size %-4d cosigned %d of %d, quorum %d", c.Log, c.Size, c.Cosigned, c.Witnesses, c.Quorum)
		if len(c.Warnings) > 0 {
			line += "  warning: " + strings.Join(c.Warnings, ", ")
		}
		fmt.Fprintln(w, line)
	}
	if d := r.WitnessDeclaration(); d != "" {
		fmt.Fprintf(w, "  witnesses: %s (declared by the fleet root, not shown by the bundle)\n", d)
	}
	fmt.Fprintln(w, "\naccess ledger (decoded from verified leaves)")
	if len(r.Accesses) == 0 {
		fmt.Fprintln(w, "  no opened authentication")
	}
	for _, a := range r.Accesses {
		fmt.Fprintf(w, "  %s  %s on %s\n", ts(a.Time), a.Principal, a.Log)
		fmt.Fprintf(w, "    ticket %s, change %s, scope %s\n", a.TicketID, dash(a.ChangeRef), a.Scope)
		fmt.Fprintf(w, "    path %s, to %s %s (rule %s)\n", strings.Join(a.Path, " > "), a.Kind, a.Target, a.Rule)
		fmt.Fprintf(w, "    window %s to %s\n", ts(a.NotBefore), ts(a.NotAfter))
		// In a filtered bundle a record of this session may be present but sealed (10.7.1): say so, never "-".
		missing, noClose := "-", "    no close record in the bundle"
		if r.Filter != "" {
			missing, noClose = "none opened (a filtered bundle may hold them sealed)",
				"    no close record opened (a filtered bundle may hold it sealed)"
		}
		approvers := strings.Join(a.Approvers, ", ")
		if approvers == "" {
			approvers = missing
		}
		fmt.Fprintf(w, "    approvers %s\n", approvers)
		if a.Unclosed {
			fmt.Fprintf(w, "    no close record: closed by the node's next start, at most %ds after\n", a.DurMS/1000)
		} else if a.Closed {
			fmt.Fprintf(w, "    closed after %ds\n", a.DurMS/1000)
		} else {
			fmt.Fprintln(w, noClose)
		}
	}
	renderBastions(w, r)
	if len(r.Decisions) > 0 {
		fmt.Fprintln(w, "\napprover decisions (ctl log)")
		ids := make([]string, 0, len(r.Decisions))
		for id := range r.Decisions {
			ids = append(ids, id)
		}
		sort.Strings(ids) // the same bundle prints the same text
		for _, id := range ids {
			fmt.Fprintf(w, "  ticket %s: %s\n", id, strings.Join(r.Decisions[id], "; "))
		}
	}
	if r.Release != "" {
		fmt.Fprintln(w, "\nrelease (this bundle's own delivery, from the ctl log)")
		fmt.Fprintf(w, "  read by %s (%s) at %s\n", r.ReleaseTo, r.ReleaseTier, ts(r.ReleaseTime)) // UX run U11
		if r.ReleaseReason != "" {
			fmt.Fprintf(w, "  reason, signed by the reader: %q\n", r.ReleaseReason)
		}
		if r.ReleaseApprover != "" { // 10.6.1: the second person, named so an auditor can ask
			fmt.Fprintf(w, "  approved by read approver %s, signed\n", r.ReleaseApprover)
		} else if r.ReleaseTier == "t2" {
			fmt.Fprintln(w, "  no second person: the fleet's manifest waives it")
		}
		if r.ReleaseAnswer != "" { // S5
			fmt.Fprintf(w, "  answered by opener %s: its signed statement covers this receipt and this bundle\n",
				r.ReleaseAnswer)
		}
	}
	fmt.Fprintln(w, "\nnotes")
	for _, n := range r.Notes {
		fmt.Fprintln(w, "  - "+n)
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
