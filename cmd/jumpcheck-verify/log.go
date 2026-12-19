package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
)

// runLog checks a node's log directory against the node's log_vkey. A refusal prints the first problem's code,
// then every problem, first bad line first.
func runLog(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(errOut)
	vkey := fs.String("vkey", "", "the node's log_vkey, as its topology member carries it")
	if fs.Parse(args) != nil || *vkey == "" || fs.NArg() != 1 {
		fmt.Fprintln(errOut, usage)
		return 2
	}
	vk, err := objects.ParseVkey(*vkey, objects.VkeyLog)
	if err != nil {
		fmt.Fprintln(errOut, "jumpcheck-verify: -vkey is not a log verifier key")
		return 2
	}
	dir := fs.Arg(0)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		fmt.Fprintln(errOut, "jumpcheck-verify: not a directory:", dir)
		return 2
	}
	rep, err := nodelog.Verify(dir, vk.Name, vk.Raw)
	if err != nil {
		fmt.Fprintln(errOut, "jumpcheck-verify:", err)
		return 2
	}
	if rep.OK() {
		fmt.Fprintln(out, "accept")
	} else {
		fmt.Fprintln(out, "refuse", rep.Problems[0].Code)
	}
	fmt.Fprintf(out, "log %s\n", vk.Name)
	fmt.Fprintf(out, "leaves: %d on disk, %d under %s\n", rep.Leaves, rep.Covered, plural(rep.Checkpoints, "checkpoint", "checkpoints"))
	for _, p := range rep.Problems {
		if p.Line > 0 {
			fmt.Fprintf(out, "  line %d: %s: %s\n", p.Line, p.Code, p.Text)
		} else {
			fmt.Fprintf(out, "  %s: %s\n", p.Code, p.Text)
		}
	}
	if rep.Leaves > rep.Covered {
		fmt.Fprintf(out, "  note: %d leaves after the last checkpoint are not vouched for yet\n", rep.Leaves-rep.Covered)
	}
	if rep.OK() {
		fmt.Fprintln(out, "  note: this checks the log against its own signed checkpoints; a log replaced whole with an older "+
			"state needs the witnesses' cosigned heads")
		return 0
	}
	return 1
}
