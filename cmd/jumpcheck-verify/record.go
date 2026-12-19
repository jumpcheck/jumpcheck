package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// runRecord checks exported OCSF records (ocsf-jsonl, one record per line) against an auditor bundle verified from
// the pinned genesis (SPEC-formats 14, 14.1). Each line prints accept or refuse, where the record points, and what
// was proven: by value when the record carries its leaf key, otherwise existence and position only.
func runRecord(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(errOut)
	genesis := fs.String("genesis", "", "the genesis digest pinned out of band")
	bundle := fs.String("bundle", "", "the auditor bundle that holds the records' logs")
	if fs.Parse(args) != nil || *genesis == "" || *bundle == "" || fs.NArg() < 1 {
		fmt.Fprintln(errOut, usage)
		return 2
	}
	if st, err := os.Stat(*bundle); err != nil || !st.IsDir() {
		fmt.Fprintln(errOut, "jumpcheck-verify: not a directory:", *bundle)
		return 2
	}
	rep, err := objects.VerifyAuditorBundleWith(os.DirFS(*bundle), *genesis, objects.AuditOptions{})
	if err != nil {
		code := "internal"
		if e, ok := err.(*reason.Error); ok {
			code = e.Code
		}
		fmt.Fprintln(out, "refuse", code)
		fmt.Fprintln(out, "  the bundle does not verify, so no record can be checked against it")
		return 1
	}
	refused, partial := 0, 0
	for _, name := range fs.Args() {
		f, err := os.Open(name)
		if err != nil {
			fmt.Fprintln(errOut, "jumpcheck-verify:", err)
			return 2
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 1<<16), objects.ExportRecordCap+1)
		line := 0
		for sc.Scan() {
			line++
			if len(sc.Bytes()) == 0 {
				continue
			}
			vs, err := objects.VerifyExportRecord(rep.Logs, sc.Bytes())
			if err != nil {
				refused++
				code := "internal"
				if e, ok := err.(*reason.Error); ok {
					code = e.Code
				}
				fmt.Fprintf(out, "%s:%d: refuse %s\n", name, line, code)
				continue
			}
			for _, v := range vs {
				how := "by value (" + v.Kind + ")"
				if v.Opened && !v.ByValue {
					how = "leaf opened (" + v.Kind + "), the finding's own members are controller assertions"
				} else if !v.Opened {
					partial++
					how = "existence and position only"
					if v.Tier == "t1" {
						how += " (t1: content needs the reader's salt)"
					}
				}
				fmt.Fprintf(out, "%s:%d: accept %s:%d %s %s\n", name, line, v.Log, v.Index, v.Tier, how)
			}
		}
		err = sc.Err()
		f.Close()
		if err != nil {
			fmt.Fprintf(out, "%s:%d: refuse size_exceeded\n", name, line+1)
			refused++
		}
	}
	if partial > 0 {
		fmt.Fprintf(out, "note: %d records were checked for existence and position only; an altered mapped member "+
			"in those is not detected\n", partial)
	}
	if refused > 0 {
		return 1
	}
	return 0
}
