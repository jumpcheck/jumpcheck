// Command jumpcheck-ceremony makes a fleet from a signed contract: the plan, the keys, the genesis and later
// manifests, the topology, the node files and the ceremony record. It never
// holds a root, topology, enrolment, time-reset or maintainer private key: people sign with ssh-keygen, and every
// output is checked with the verifier the node runs.
//
//	jumpcheck-ceremony plan -dir D -profile customer|customer-sites|vendor -label L -customer C -log-host H
//	jumpcheck-ceremony check -dir D
//	jumpcheck-ceremony keys -dir D [-holder ID | -slot KIND/ID -pub FILE -claim FILE]
//	jumpcheck-ceremony keys -audit-out PRIVATE -audit-pub PUBLIC
//	jumpcheck-ceremony manifest -dir D
//	jumpcheck-ceremony collect -dir D
//	jumpcheck-ceremony member -node N -host-key FILE -log-key FILE -listen A:P[,A:P] -egress A[,A] -out FILE
//	jumpcheck-ceremony topology -dir D
//	jumpcheck-ceremony compile -dir D [-preview] [-example]
//	jumpcheck-ceremony node-file -dir D -node N -out FILE [-skew 60]
//	jumpcheck-ceremony record -dir D -kind genesis|manifest|topology -present "Name, Name" [-note TEXT]
//	jumpcheck-ceremony show [-key MY.PUB] FILE
//
// Exit status: 0 done, 1 refused or failed, 2 usage, 3 waiting (signatures or keys still missing).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jumpcheck/jumpcheck/ceremony"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = `usage: jumpcheck-ceremony <step> [flags]
steps, in ceremony order:
  plan      write plan.json from a profile (customer, customer-sites, vendor)
  check     check the plan: refusals, warnings and the questions to answer before genesis
  keys      list the keys still missing with the command each holder runs; -slot/-pub collects one
  manifest  make the next manifest (the genesis first) and its summary in words
  collect   file incoming signatures (<file>.<id>.sig) and verify both chains
  member    on a node host: write the member request for the topology
  topology  make the next topology from the member requests
  compile   compile the policy source (policy/*.toml) into one policy per node, with a preview in words
  node-file write a node's node.json, checked with the node's own loader
  record    write the ceremony record for the custodian
  show      describe a manifest or topology from its bytes, on the signer's own device
every step takes -help`

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errw, usage)
		return 2
	}
	fs := flag.NewFlagSet("jumpcheck-ceremony "+args[0], flag.ContinueOnError)
	fs.SetOutput(errw)
	dir := fs.String("dir", "", "the fleet directory")
	now := fs.Int64("now", 0, "Unix time to use instead of the clock (tests and rehearsals)")
	pin := fs.String("genesis", os.Getenv("JUMPCHECK_GENESIS"), "the genesis digest read aloud at the genesis "+
		"ceremony; required once the fleet has a genesis (default $JUMPCHECK_GENESIS)")
	fail := func(err error) int { fmt.Fprintln(errw, "jumpcheck-ceremony:", err); return 1 }
	warned := false
	clock := func() int64 {
		if *now != 0 {
			if !warned { // a hand-set clock is for tests and rehearsals only, and says so (red team CT-19)
				fmt.Fprintln(errw, "jumpcheck-ceremony: rehearsal: the clock is set by -now; what this makes is not "+
					"for a real fleet")
				warned = true
			}
			return *now
		}
		return time.Now().Unix()
	}
	pinRefused := false
	dirCode := func() int { // a refused pin is a refusal (1), a missing flag is usage (2)
		if pinRefused {
			return 1
		}
		return 2
	}
	needDir := func() bool {
		if *dir == "" {
			fmt.Fprintln(errw, "jumpcheck-ceremony: -dir is required")
			return false
		}
		if err := ceremony.CheckPin(*dir, *pin); err != nil {
			fmt.Fprintln(errw, "jumpcheck-ceremony:", err)
			pinRefused = true
			return false
		}
		return true
	}
	switch args[0] {
	case "plan":
		profile := fs.String("profile", "customer", "customer, customer-sites or vendor")
		label := fs.String("label", "", "the fleet's name, as people say it")
		customer := fs.String("customer", "", "the organisation that owns the fleet")
		host := fs.String("log-host", "", "a host name under the customer's own domain, for the log origin")
		if fs.Parse(args[1:]) != nil || !needDir() {
			return dirCode()
		}
		if _, err := os.Stat(*dir + "/plan.json"); err == nil {
			return fail(fmt.Errorf("%s/plan.json exists: edit it, or use another directory", *dir))
		}
		p, err := ceremony.NewPlan(*profile, *label, *customer, *host)
		if err != nil {
			return fail(err)
		}
		if err := ceremony.SavePlan(*dir, p); err != nil {
			return fail(err)
		}
		fmt.Fprintf(out, "wrote %s/plan.json (profile %s). Fill in the names, then run: jumpcheck-ceremony check -dir %s\n",
			*dir, *profile, *dir)
		return 0
	case "check":
		if fs.Parse(args[1:]) != nil || !needDir() {
			return dirCode()
		}
		p, err := ceremony.LoadPlan(*dir)
		if err != nil {
			return fail(err)
		}
		code := 0
		for _, f := range ceremony.Check(p) {
			fmt.Fprintf(out, "%-6s %s\n", f.Level, f.Text)
			if f.Level == "refuse" {
				code = 1
			}
		}
		if code == 0 {
			fmt.Fprintln(out, "The plan can go to the ceremony. Next: jumpcheck-ceremony keys -dir "+*dir)
		}
		return code
	case "keys":
		slot := fs.String("slot", "", "the slot to collect, KIND/ID")
		pub := fs.String("pub", "", "the public key file to collect for -slot")
		claim := fs.String("claim", "", "with -slot: the holder's key claim (ssh-keygen -Y sign over keys/claims/...)")
		holder := fs.String("holder", "", "list only this holder's missing keys, with the steps for each")
		auditOut := fs.String("audit-out", "", "make an audit key: write the private key here (on the opener host)")
		auditPub := fs.String("audit-pub", "", "with -audit-out: write the public key here")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		if *auditOut != "" {
			if *auditPub == "" {
				fmt.Fprintln(errw, "jumpcheck-ceremony: -audit-out needs -audit-pub")
				return 2
			}
			if err := ceremony.MakeAuditKey(*auditOut, *auditPub); err != nil {
				return fail(err)
			}
			fmt.Fprintf(out, "audit key made: private %s (keep it on this host), public %s (bring it to the ceremony)\n",
				*auditOut, *auditPub)
			return 0
		}
		if !needDir() {
			return dirCode()
		}
		p, err := ceremony.LoadPlan(*dir)
		if err != nil {
			return fail(err)
		}
		if *slot != "" {
			if *pub == "" {
				fmt.Fprintln(errw, "jumpcheck-ceremony: -slot needs -pub")
				return 2
			}
			s, err := ceremony.CollectKey(*dir, p, *slot, *pub, *claim)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(out, "collected %s: %s\n", s.Path(), s.Who)
		}
		if err := ceremony.WriteClaimTexts(*dir, p); err != nil {
			return fail(err)
		}
		miss := ceremony.Missing(*dir, p)
		if len(miss) == 0 {
			fmt.Fprintln(out, "Every key is collected. Next: jumpcheck-ceremony manifest -dir "+*dir)
			return 0
		}
		ids, by := ceremony.HolderGroups(miss)
		if *slot != "" { // after a collect: the count, not the whole list again (UX run U1)
			fmt.Fprintf(out, "%d keys still missing, from %d holders. List them: jumpcheck-ceremony keys -dir %s\n",
				len(miss), len(ids), *dir)
			return 3
		}
		if *holder != "" { // one holder's keys, with the steps (UX run U3)
			mine := by[*holder]
			if len(mine) == 0 {
				fmt.Fprintf(out, "%s owes no keys.\n", *holder)
				return 0
			}
			fmt.Fprintf(out, "%s still owes %d keys:\n", mine[0].Who, len(mine))
			for _, s := range mine {
				fmt.Fprintf(out, "%s:\n    %s\n", s.Path(), ceremony.KeygenCommand(*dir, s))
			}
			return 3
		}
		fmt.Fprintf(out, "%d keys still missing, from %d holders:\n", len(miss), len(ids))
		for _, id := range ids {
			var kinds []string
			for _, s := range by[id] {
				kinds = append(kinds, s.Kind)
			}
			who := strings.TrimSpace(by[id][0].Who)
			if who == "" || strings.HasPrefix(who, "(") {
				who = strings.TrimSpace(id + " " + who) // a template slot with no name yet
			}
			fmt.Fprintf(out, "  %s: %s (-holder %s)\n", who, strings.Join(kinds, ", "), id)
		}
		fmt.Fprintf(out, "The steps for one holder: jumpcheck-ceremony keys -dir %s -holder <id>\n", *dir)
		return 3
	case "manifest":
		if fs.Parse(args[1:]) != nil || !needDir() {
			return dirCode()
		}
		p, err := ceremony.LoadPlan(*dir)
		if err != nil {
			return fail(err)
		}
		serial, _, summary, err := ceremony.BuildManifest(*dir, p, clock())
		if err != nil {
			return fail(err)
		}
		fmt.Fprint(out, summary)
		if serial == 1 {
			fmt.Fprintln(out, "\nThe genesis is agreed by its digest: read it aloud and let each root holder confirm.")
			fmt.Fprintln(out, "Each root holder also signs it, so the record shows who agreed and that their keys work:")
		} else {
			fmt.Fprintln(out, "\nSigners (for a root rotation also enough holders of the previous root set):")
		}
		for _, c := range ceremony.SignCommands(*dir, p, "manifests", serial) {
			fmt.Fprintln(out, "  "+c)
		}
		fmt.Fprintln(out, "Then: jumpcheck-ceremony collect -dir "+*dir)
		return 0
	case "collect":
		if fs.Parse(args[1:]) != nil || !needDir() {
			return dirCode()
		}
		p, err := ceremony.LoadPlan(*dir)
		if err != nil {
			return fail(err)
		}
		st, err := ceremony.Collect(*dir, p)
		if err != nil {
			return fail(err)
		}
		for _, n := range st.Notes {
			fmt.Fprintln(out, n)
		}
		code := 0
		for _, h := range st.Heads {
			state := "verified"
			if !h.Done {
				state, code = "waiting: "+h.Waiting, 3
			}
			signers := strings.Join(h.Signers, ", ")
			if signers == "" {
				signers = "nobody yet"
			}
			fmt.Fprintf(out, "%s %d: signed by %s; %s\n", ceremony.ChainKind(h.Chain), h.Serial, signers, state)
		}
		return code
	case "member":
		nodeID := fs.String("node", "", "this node's id, as in the plan")
		hk := fs.String("host-key", "", "the node's host public key (ssh-ed25519)")
		lk := fs.String("log-key", "", "the node's log public key (ssh-ed25519)")
		listen := fs.String("listen", "", "listen addresses, address:port, comma separated")
		egress := fs.String("egress", "", "egress addresses the next node sees (the public one behind 1:1 NAT)")
		o := fs.String("out", "", "the member request file to write")
		if fs.Parse(args[1:]) != nil || *nodeID == "" || *hk == "" || *lk == "" || *o == "" {
			fmt.Fprintln(errw, "jumpcheck-ceremony member: -node, -host-key, -log-key, -listen, -egress and -out are required")
			return 2
		}
		m, err := ceremony.MakeMember(*nodeID, *hk, *lk, split(*listen), split(*egress), *o)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(out, "wrote %s for node %s. Copy it to <fleet dir>/members/%s.json for the topology ceremony.\n",
			*o, m.Node, m.Node)
		return 0
	case "topology":
		if fs.Parse(args[1:]) != nil || !needDir() {
			return dirCode()
		}
		p, err := ceremony.LoadPlan(*dir)
		if err != nil {
			return fail(err)
		}
		serial, _, summary, err := ceremony.BuildTopology(*dir, p, clock())
		if err != nil {
			return fail(err)
		}
		fmt.Fprint(out, summary)
		fmt.Fprintln(out, "\nSigners (topology key holders):")
		for _, c := range ceremony.SignCommands(*dir, p, "topologies", serial) {
			fmt.Fprintln(out, "  "+c)
		}
		fmt.Fprintln(out, "Then: jumpcheck-ceremony collect -dir "+*dir)
		return 0
	case "compile":
		example := fs.Bool("example", false, "write a starting policy source to <dir>/policy/fleet.toml")
		dry := fs.Bool("preview", false, "show the preview only; write nothing")
		if fs.Parse(args[1:]) != nil || !needDir() {
			return dirCode()
		}
		if *example {
			f := *dir + "/policy/fleet.toml"
			if _, err := os.Stat(f); err == nil {
				return fail(fmt.Errorf("%s exists", f))
			}
			if err := os.MkdirAll(*dir+"/policy", 0o755); err != nil {
				return fail(err)
			}
			if err := os.WriteFile(f, []byte(ceremony.ExampleSource), 0o644); err != nil {
				return fail(err)
			}
			fmt.Fprintf(out, "wrote %s: edit the targets, people and rules, then run compile -preview\n", f)
			return 0
		}
		p, err := ceremony.LoadPlan(*dir)
		if err != nil {
			return fail(err)
		}
		src, err := ceremony.LoadSource(*dir)
		if err != nil {
			return fail(err)
		}
		c, err := ceremony.Compile(*dir, p, src)
		if err != nil {
			return fail(err)
		}
		fmt.Fprint(out, c.Preview)
		if *dry {
			return 0
		}
		if err := ceremony.WriteCompiled(*dir, c); err != nil {
			return fail(err)
		}
		fmt.Fprintf(out, "\nwrote %d node policies under %s/compiled. The owner approves the change; the signer "+
			"signs it (build step 3).\n", len(c.Policies), *dir)
		return 0
	case "node-file":
		nodeID := fs.String("node", "", "the node id")
		o := fs.String("out", "", "the node file to write")
		skew := fs.Int64("skew", 60, "the fleet's skew_s, seconds")
		if fs.Parse(args[1:]) != nil || !needDir() || *nodeID == "" || *o == "" {
			return dirCode()
		}
		p, err := ceremony.LoadPlan(*dir)
		if err != nil {
			return fail(err)
		}
		if err := ceremony.NodeFile(*dir, p, *nodeID, *skew, clock(), *o); err != nil {
			return fail(err)
		}
		fmt.Fprintf(out, "wrote %s; the node's own loader accepts it.\n", *o)
		return 0
	case "record":
		kind := fs.String("kind", "", "genesis, manifest or topology")
		present := fs.String("present", "", "who was present, comma separated")
		note := fs.String("note", "", "anything the custodian should keep with the record")
		if fs.Parse(args[1:]) != nil || !needDir() {
			return dirCode()
		}
		p, err := ceremony.LoadPlan(*dir)
		if err != nil {
			return fail(err)
		}
		md, err := ceremony.WriteRecord(*dir, p, *kind, split(*present), *note, clock(), *now != 0)
		if err != nil {
			return fail(err)
		}
		fmt.Fprint(out, md)
		if strings.Contains(md, "NOT COMPLETE") {
			return 3
		}
		return 0
	case "show":
		key := fs.String("key", "", "your own public key file: show marks it and names the roles that hold it")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 1 {
			fmt.Fprintln(errw, "jumpcheck-ceremony show [-key <your.pub>] <manifest or topology file>: run it on "+
				"your own device")
			return 2
		}
		text, err := ceremony.Show(fs.Arg(0), *key)
		if err != nil {
			return fail(err)
		}
		fmt.Fprint(out, text)
		return 0
	case "-h", "-help", "--help", "help":
		fmt.Fprintln(out, usage)
		return 0
	}
	fmt.Fprintf(errw, "jumpcheck-ceremony: unknown step %q\n%s\n", args[0], usage)
	return 2
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
