package ceremony

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"github.com/jumpcheck/jumpcheck/node"
)

// dayZero builds the lab fleet up to a verified topology and returns its directory, plan and keys.
func dayZero(t *testing.T) (string, *Plan, map[string]*tkey) {
	t.Helper()
	dir := t.TempDir()
	p := labPlan()
	if err := SavePlan(dir, p); err != nil {
		t.Fatal(err)
	}
	keys := collectAll(t, dir, p)
	if _, _, _, err := BuildManifest(dir, p, t0); err != nil {
		t.Fatal(err)
	}
	incoming(t, dir, "manifests", 1, NSManifest, "mark", keys["root/mark"])
	incoming(t, dir, "manifests", 1, NSManifest, "ingrid", keys["root/ingrid"])
	member(t, dir, "edge-1", "10.0.1.10")
	member(t, dir, "site-1", "10.0.2.10")
	if _, _, _, err := BuildTopology(dir, p, t0+3600); err != nil {
		t.Fatal(err)
	}
	incoming(t, dir, "topologies", 1, NSTopology, "sanne", keys["topology/sanne"])
	return dir, p, keys
}

func writeSource(t *testing.T, dir, text string) *Source {
	t.Helper()
	os.MkdirAll(filepath.Join(dir, "policy"), 0o755)
	if err := os.WriteFile(filepath.Join(dir, "policy", "fleet.toml"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	src, err := LoadSource(dir)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

const extraRules = `
[targets.hmi-emmen]
title = "HMI of the Emmen packing line"
address = "10.0.4.20:3389"
kind = "rdp"
nla_tls = true
group = "site"

[people.sanne]
name = "Sanne"
org = "Delta"

[rules.sanne-hmi-emmen]
title = "Sanne may operate the Emmen HMI"
who = "sanne"
target = "hmi-emmen"
scope = "control"
approvals = 2
max_hours = 2
path = ["edge", "site"]
`

func ruleIDsOf(t *testing.T, pol []byte) map[string]*jcss.Value {
	t.Helper()
	v, err := jcss.Parse(pol, jcss.Options{MaxBytes: objects.PolicyCap})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*jcss.Value{}
	rs, _ := v.Get("rules")
	for i := range rs.Arr {
		id, _ := rs.Arr[i].Get("id")
		out[id.Str] = &rs.Arr[i]
	}
	return out
}

func TestCompile(t *testing.T) {
	dir, p, keys := dayZero(t)
	src := writeSource(t, dir, ExampleSource+extraRules)
	c, err := Compile(dir, p, src)
	if err != nil {
		t.Fatal(err)
	}
	edge, site := ruleIDsOf(t, c.Policies["edge-1"]), ruleIDsOf(t, c.Policies["site-1"])
	if edge["brinkmann-watch-plc1"] == nil || edge["sanne-hmi-emmen-hop"] == nil || len(edge) != 2 {
		t.Fatalf("edge-1 rules: %v", edge)
	}
	if r := site["sanne-hmi-emmen"]; r == nil || len(site) != 1 {
		t.Fatalf("site-1 rules: %v", site)
	} else if pred, _ := r.Get("pred"); pred.Arr[0].Str != "edge" {
		t.Fatalf("site-1 final rule pred: %v", pred.Arr[0].Str)
	}
	if hop := edge["sanne-hmi-emmen-hop"]; hop != nil {
		if tg, _ := hop.Get("target"); tg.Str != "site" {
			t.Fatalf("hop target %q", tg.Str)
		}
	}
	if ve, _ := edge["brinkmann-watch-plc1"].Get("view_enforced"); ve.Str != "node" {
		t.Fatalf("modbus view_enforced %q", ve.Str)
	}
	for _, want := range []string{
		"Brinkmann may watch PLC 1 at Lelystad: Youssef (Brinkmann), principal youssef, may watch PLC 1 on line 2",
		`rule brinkmann-watch-plc1 (Brinkmann may watch PLC 1 at Lelystad): approvals={k=1 types=`, `principal="youssef"`,
		"deny: none", "holders: none", "edge-1: first policy (no signed bundle yet)",
		"Served by edge-1.", "through edge > site", "approved by 2 of ingrid, pieter",
		"no enrolled key yet for Sanne, Youssef"} {
		if !strings.Contains(c.Preview, want) {
			t.Errorf("preview lacks %q:\n%s", want, c.Preview)
		}
	}
	// U9: a line every node has is printed once, under "On all N nodes"; every node's own lines still appear.
	if len(c.Policies) > 1 {
		if strings.Count(c.Preview, "  deny: none\n") != 1 || !strings.Contains(c.Preview, "On all ") {
			t.Errorf("shared lines repeated per node:\n%s", c.Preview)
		}
		for n := range c.Policies {
			if !strings.Contains(c.Preview, "\n"+n+", policy sha256:") {
				t.Errorf("node %s has no section:\n%s", n, c.Preview)
			}
		}
	}
	again, err := Compile(dir, p, src)
	if err != nil {
		t.Fatal(err)
	}
	for n, b := range c.Policies {
		if !bytes.Equal(b, again.Policies[n]) {
			t.Fatalf("node %s: two compiles of one source differ", n)
		}
	}

	// The compiled policy, wrapped and signed with the bundle key, is a node file the node loads.
	pol := c.Policies["edge-1"]
	wo := jcss.Obj{"v": 1, "typ": "jumpcheck-bundle-v1", "fleet": fleetOf(t, dir), "node": "edge-1",
		"group": "edge", "serial": 1, "issued": t0 + 7200, "not_after": t0 + 7200 + 7*86400,
		"warn_after": t0 + 7200 + 5*86400, "policy_hash": objects.Digest(pol),
		"policy": base64.StdEncoding.EncodeToString(pol)}
	for k, v := range approve(t, dir, fleetOf(t, dir), "edge-1", "edge", pol, keys["maintainer/ingrid"], t0+7200) {
		wo[k] = v
	}
	w, _ := jcss.Encode(wo)
	blob, err := sshsig.DecodeArmor(keys["bundle/signer"].sign(t, "jumpcheck-bundle-v1", w))
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "bundles", "edge-1"), 0o755)
	os.WriteFile(filepath.Join(dir, "bundles", "edge-1", "1.json"), envelope.Encode(w, blob), 0o644)
	out := filepath.Join(t.TempDir(), "node.json")
	if err := NodeFile(dir, p, "edge-1", 60, t0+7300, out); err != nil {
		t.Fatalf("node file around the compiled policy: %v", err)
	}
	nb, _ := os.ReadFile(out)
	if _, err := node.Load(nb, t0+7300); err != nil {
		t.Fatal(err)
	}

	// Changes in words against the previous compile.
	if err := WriteCompiled(dir, c); err != nil {
		t.Fatal(err)
	}
	src = writeSource(t, dir, ExampleSource)
	c2, err := Compile(dir, p, src)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c2.Preview, "edge-1, against bundle 1") ||
		!strings.Contains(c2.Preview, "edge-1 - rule sanne-hmi-emmen") {
		t.Fatalf("changes:\n%s", c2.Preview)
	}

	// CT-4: same rule id and title, another principal: the change shows, and removing compiled/ hides nothing.
	os.RemoveAll(filepath.Join(dir, "compiled"))
	src = writeSource(t, dir, mspEng)
	c3, err := Compile(dir, p, src)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`edge-1 - rule brinkmann-watch-plc1`, `edge-1 + rule brinkmann-watch-plc1`,
		`principal="msp-eng"`,
		"principal msp-eng, may watch"} {
		if !strings.Contains(c3.Preview, want) {
			t.Errorf("principal change: preview lacks %q:\n%s", want, c3.Preview)
		}
	}

	// CT-5: a control character in a title is refused when the source is read; the preview escapes as a backstop.
	os.WriteFile(filepath.Join(dir, "policy", "fleet.toml"), []byte(strings.Replace(ExampleSource,
		`title = "Brinkmann may watch PLC 1 at Lelystad"`, `title = "Brinkmann may watch\u001b[2K PLC 1"`, 1)), 0o644)
	if _, err := LoadSource(dir); err == nil || !strings.Contains(err.Error(), "control character 0x1b") {
		t.Errorf("escape in a title: %v", err)
	}
	if got := safe("a\x1b[2Kb\rc"); got != `a\x1b[2Kb\x0dc` {
		t.Errorf("safe: %q", got)
	}
	src = writeSource(t, dir, mspEng)

	// CT-4: a bundle file the fleet did not sign gives no baseline and says so.
	other := newKey(t, "planted", false)
	ob, _ := sshsig.DecodeArmor(other.sign(t, "jumpcheck-bundle-v1", w))
	os.WriteFile(filepath.Join(dir, "bundles", "edge-1", "2.json"), envelope.Encode(w, ob), 0o644)
	c5, err := Compile(dir, p, src)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c5.Preview, "2.json does not verify as this fleet's bundle for edge-1") {
		t.Errorf("planted bundle:\n%s", c5.Preview)
	}
}

// mspEng is the example source with Youssef's principal set to a shared login.
var mspEng = strings.Replace(ExampleSource, `org = "Brinkmann"`, "org = \"Brinkmann\"\nprincipal = \"msp-eng\"", 1)

func fleetOf(t *testing.T, dir string) string {
	_, mp := chainHead(dir, "manifests")
	m, err := objects.ParseManifest(mp)
	if err != nil {
		t.Fatal(err)
	}
	return m.Fleet
}

func TestCompileRefuses(t *testing.T) {
	dir, p, _ := dayZero(t)
	base := ExampleSource + extraRules
	cases := []struct{ name, old, new, want string }{
		{"telnet port", `address = "10.0.4.20:3389"`, `address = "10.0.4.20:23"`, "port 23 is refused"},
		// K1: an rdp target without the NLA and TLS declaration, WinRM over HTTP, the Docker API, and UDP
		{"rdp without nla and tls", `kind = "rdp"
nla_tls = true
`, `kind = "rdp"
`,
			"RDP without Network Level Authentication over TLS is refused"},
		{"rdp with the declaration false", `nla_tls = true`, `nla_tls = false`,
			"Set nla_tls = true"},
		{"winps on 5985", `address = "10.0.4.20:3389"
kind = "rdp"
nla_tls = true
`, `address = "10.0.4.20:5985"
kind = "winps"
`,
			"port 5985 is refused: WinRM over HTTP 5985"},
		{"docker api", `address = "10.0.4.20:3389"
kind = "rdp"
nla_tls = true
`, `address = "10.0.4.20:2375"
kind = "https"
`,
			"port 2375 is refused: Docker API on 2375"},
		{"udp scheme", `address = "10.0.4.20:3389"`, `address = "udp://10.0.4.20:3389"`,
			"UDP targets"},
		{"udp suffix", `address = "10.0.4.20:3389"`, `address = "10.0.4.20:3389/udp"`,
			"UDP targets"},
		{"snmp port", `address = "10.0.4.20:3389"
kind = "rdp"
nla_tls = true
`, `address = "10.0.4.20:161"
kind = "ssh"
`,
			"port 161 is refused: UDP targets"},
		{"ipmi port", `address = "10.0.4.20:3389"
kind = "rdp"
nla_tls = true
`, `address = "10.0.4.20:623"
kind = "https"
`,
			"port 623 is refused: UDP targets"},
		{"nla on another kind", `address = "10.0.4.20:3389"
kind = "rdp"
nla_tls = true
`, `address = "10.0.4.20:22"
kind = "ssh"
nla_tls = true
`,
			"for rdp targets only"},
		{"modbus control", "scope = \"view\"\napprovals = 1", "scope = \"control\"\napprovals = 1", "view-only"},
		{"view without enforcement", "scope = \"control\"\napprovals = 2", "scope = \"view\"\napprovals = 2",
			"who keeps it view-only"},
		{"client view with one approval", "scope = \"control\"\napprovals = 2",
			"scope = \"view\"\nview_enforced = \"client\"\napprovals = 1", "at least 2 approvals"},
		{"unknown approver", `# approvers = ["ingrid", "pieter"]`, `approvers = ["ingrid", "nobody"]`,
			"not an approver in manifest"},
		{"no title", `title = "Sanne may operate the Emmen HMI"`, `title = ""`, "has no title"},
		{"unknown target", `target = "hmi-emmen"`, `target = "hmi-x"`, "not defined under [targets]"},
		{"window too long", "\nmax_hours = 2\n", "\nmax_hours = 48\n", "max_hours is 1 to 24"},
		{"path not ending at the target", `path = ["edge", "site"]`, `path = ["site", "edge"]`, "must end at site"},
		{"no approver of the type", "approvals = 2\nmax_hours", "approvals = 2\napproval_types = [\"keyclerk\"]\nmax_hours",
			"nobody in the approver set approves with keyclerk"},
		{"listen outside the topology", "[targets.plc-1]",
			"[nodes.edge-1]\nlisten = [\"10.0.9.9:22\"]\n\n[targets.plc-1]", "would refuse this policy"},
		{"bad settings", `on_stale = "refuse"`, `on_stale = "maybe"`, "on_stale is one of"},
		{"no pred_auth", "pred_auth = \"key\"\n", "", "settings.pred_auth is required"},
		{"break-glass source any", "pred_auth = \"key\"\n", "pred_auth = \"key\"\nbreak_glass_sources = [\"0.0.0.0/0\"]\n",
			`"0.0.0.0/0" is not a prefix`},
		{"break-glass source host bits", "pred_auth = \"key\"\n",
			"pred_auth = \"key\"\nbreak_glass_sources = [\"10.30.0.5/24\"]\n", `"10.30.0.5/24" is not a prefix`},
	}
	for _, c := range cases {
		if !strings.Contains(base, c.old) {
			t.Fatalf("%s: the base source lacks %q", c.name, c.old)
		}
		src := writeSource(t, dir, strings.Replace(base, c.old, c.new, 1))
		_, err := Compile(dir, p, src)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", c.name, c.want, err)
		}
	}
	os.WriteFile(filepath.Join(dir, "policy", "more.toml"), []byte(extraRules), 0o644)
	writeSource(t, dir, ExampleSource) // fleet.toml without the extra rules
	os.WriteFile(filepath.Join(dir, "policy", "dup.toml"), []byte("[targets.plc-1]\ntitle = \"x\"\n"), 0o644)
	if _, err := LoadSource(dir); err == nil || !strings.Contains(err.Error(), "defined in another file") {
		t.Errorf("a target in two files: %v", err)
	}
}

// TestLoadRefuses covers what is refused when a plan is read, before any step builds a path or prints a label from
// it: an id that is not path-safe (CT-20), a "|" or control character in a label (CT-5) and an oversized file (CT-21).
func TestLoadRefuses(t *testing.T) {
	cases := map[string]func(p *Plan){
		"an id": func(p *Plan) { p.Roles["root"].Holders[0].ID = "../x" },
		"|":     func(p *Plan) { p.Label = "Fleet | evil" },
		"0xd":   func(p *Plan) { p.Customer = "Acme\rInjected" },
	}
	for want, mut := range cases {
		dir := t.TempDir()
		p := labPlan()
		mut(p)
		if err := SavePlan(dir, p); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPlan(dir); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "plan.json"), bytes.Repeat([]byte(" "), maxInput+1), 0o644)
	if _, err := LoadPlan(dir); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized plan: %v", err)
	}
	if err := SavePlan(dir, labPlan()); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlan(dir); err != nil {
		t.Errorf("the lab plan: %v", err)
	}
}

// break_glass_sources (draft 7, R15) reaches the compiled policy's break_glass object, sorted.
func TestCompileBreakGlassSources(t *testing.T) {
	dir, p, _ := dayZero(t)
	s := strings.Replace(ExampleSource, "pred_auth = \"key\"\n", "pred_auth = \"key\"\nbreak_glass_hours = 4\n"+
		"break_glass_sources = [\"[fd00:30::]/64\", \"10.30.0.0/24\"]\n", 1)
	s = strings.Replace(s, "approvals = 1\nmax_hours = 4\n", "approvals = 1\nmax_hours = 4\nbreak_glass = true\n", 1)
	c, err := Compile(dir, p, writeSource(t, dir, s))
	if err != nil {
		t.Fatal(err)
	}
	v, err := jcss.Parse(c.Policies["edge-1"], jcss.Options{MaxBytes: objects.PolicyCap})
	if err != nil {
		t.Fatal(err)
	}
	bg, ok := v.Get("break_glass")
	if !ok {
		t.Fatal("no break_glass object")
	}
	src, ok := bg.Get("sources")
	if !ok || len(src.Arr) != 2 || src.Arr[0].Str != "10.30.0.0/24" || src.Arr[1].Str != "[fd00:30::]/64" {
		t.Fatalf("break_glass.sources: %+v", src)
	}
}

// Draft 7 (PA-10): the compiler emits deny sorted by identity and refuses one identity twice.
func TestCompileDenyIsASet(t *testing.T) {
	dir, p, _ := dayZero(t)
	tk := "\n[[deny]]\nwhat = \"lost laptop\"\nticket = \"0123456789abcdef0123456789abcdef\"\nuntil = \"2030-01-01\"\n"
	ca := "\n[[deny]]\nwhat = \"leaked cert\"\ncert_ca = \"SHA256:" + strings.Repeat("A", 43) + "\"\ncert_serial = 7\nuntil = \"2030-01-01\"\n"
	c, err := Compile(dir, p, writeSource(t, dir, ExampleSource+tk+ca))
	if err != nil {
		t.Fatal(err)
	}
	v, err := jcss.Parse(c.Policies["edge-1"], jcss.Options{MaxBytes: objects.PolicyCap})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := v.Get("deny")
	if len(d.Arr) != 2 {
		t.Fatalf("deny: %d entries", len(d.Arr))
	}
	if tt, _ := d.Arr[0].Get("t"); tt.Str != "cert" {
		t.Fatalf("deny not sorted by identity: first is %s", tt.Str)
	}
	if _, err := Compile(dir, p, writeSource(t, dir, ExampleSource+tk+strings.Replace(tk, "2030", "2031", 1))); err == nil ||
		!strings.Contains(err.Error(), "revoke the same ticket") {
		t.Fatalf("one ticket twice: %v", err)
	}
}
