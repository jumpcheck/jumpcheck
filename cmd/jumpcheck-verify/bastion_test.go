package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// V5, offline: a bundle with a bastion log verifies, and the verdict says what the bastion reported and what its
// records cannot show (SPEC-formats 10.9).
func TestBastionLogVerdict(t *testing.T) {
	g := vecgen.DemoGenesis()
	rep, err := objects.VerifyAuditorBundle(mapFS(vecgen.DemoBundleWith(vecgen.DemoOpts{BastionLog: true})), g)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	render(&b, rep)
	out := b.String()
	t.Log("\n" + out)
	for _, want := range []string{
		"  bst-ovh  openssh OpenSSH_9.2p1 Debian-2+deb12u7\n",
		"    window ",
		"    10 lines opened: child 2, close 2, forward_ok 1, forward_refused 1, forward_request 1, login 2, " +
			"transferred 1 (level debug1, verbose)\n",
		"    shells or other channels possible: targets incomplete (allows shell, tty)\n",
		"    at level verbose, allowed forwards and their targets are not logged\n",
		"    the journal may drop lines; dropped counts are in the log: 51 dropped\n",
		"    not sealed: 3 lines of connections below VERBOSE, 55 pre-authentication lines (counted only)\n",
		"a bastion log is the bastion's word",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("verdict lacks %q", want)
		}
	}
	if strings.Contains(out, "version not among") || strings.Contains(out, "no clear state") {
		t.Error("a measured bastion log was stated as unmeasured, or as a node without state")
	}

	// Refusals: a sealed line changed (sums redone) breaks the log's tree; another record's key opens nothing.
	for _, c := range []struct {
		name string
		mod  func(map[string][]byte)
		want string
	}{
		{"bastion line changed", func(f map[string][]byte) {
			p := "logs/bst-ovh/leaves/3.json"
			f[p] = bytes.Replace(f[p], []byte(`"idx":3`), []byte(`"idx":3 `), 1)
			resum(f)
		}, reason.InclusionInvalid},
		{"bastion key of another record", func(f map[string][]byte) {
			f["logs/bst-ovh/keys/3.key"] = f["logs/bst-ovh/keys/4.key"]
			resum(f)
		}, reason.LeafInvalid},
	} {
		f := vecgen.DemoBundleWith(vecgen.DemoOpts{BastionLog: true})
		c.mod(f)
		if _, err := objects.VerifyAuditorBundle(mapFS(f), g); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
}

// TestUnlinkedChildLinesAreStated: the verdict states child lines no opened login names, and says nothing when
// there are none.
func TestUnlinkedChildLinesAreStated(t *testing.T) {
	var out strings.Builder
	renderBastions(&out, &objects.AuditReport{Bastions: []*objects.BastionLog{{Log: "bst-ovh", Unlinked: 2}}})
	if !strings.Contains(out.String(), "2 lines from a session child no opened login names") {
		t.Fatalf("unlinked lines not stated:\n%s", out.String())
	}
	out.Reset()
	renderBastions(&out, &objects.AuditReport{Bastions: []*objects.BastionLog{{Log: "bst-ovh"}}})
	if strings.Contains(out.String(), "session child") {
		t.Fatalf("stated without unlinked lines:\n%s", out.String())
	}
}

// A proxy-only Teleport host says it logs no sessions of its own; the source address caveat and the windows are
// said (section 10.9, Teleport, red team T2, T5, T10).
func TestRenderTeleport(t *testing.T) {
	var out strings.Builder
	b := &objects.BastionLog{Log: "bst-tp", Source: "teleport", Version: "Teleport v18.11.10", Configs: 1,
		Services: []string{"proxy"}, RecordingMode: "unknown", ProxyProtocol: "unspecified", LevelGaps: 2,
		Relayed: 3, OtherProcess: 1, Events: map[string]int{"audit_lost": 1}}
	renderBastions(&out, &objects.AuditReport{Bastions: []*objects.BastionLog{b}})
	t.Log("\n" + out.String())
	for _, want := range []string{"no SSH service on this host", "of other cluster members", "client's claim",
		"2 windows in which the level was not INFO", "lost before Teleport wrote them", "older process",
		"recording mode not in this host's configuration", "sessions are missing from this log", "a Teleport log is Teleport's word"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "version not among") {
		t.Error("the measured version reads as unmeasured")
	}
}
