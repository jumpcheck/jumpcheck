package ceremony

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"github.com/jumpcheck/jumpcheck/node"
	"golang.org/x/crypto/ssh"
)

const t0 = 1780000000 // 2026-05-28

// tkey is a test key: software ssh-ed25519, or an sk key signed in software (section 17.5).
type tkey struct {
	priv ed25519.PrivateKey
	sk   bool
}

func newKey(t *testing.T, name string, sk bool) *tkey {
	s := sha256.Sum256([]byte("jumpcheck-ceremony-test:" + name))
	return &tkey{ed25519.NewKeyFromSeed(s[:]), sk}
}

func str(out, b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(out, uint32(len(b))), b...)
}

func (k *tkey) line() string {
	pub := k.priv.Public().(ed25519.PublicKey)
	if k.sk {
		w := str(str(str(nil, []byte("sk-ssh-ed25519@openssh.com")), pub), []byte("ssh:"))
		return "sk-ssh-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(w)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(str(str(nil, []byte("ssh-ed25519")), pub))
}

func (k *tkey) sign(t *testing.T, ns string, data []byte) []byte {
	var blob []byte
	var err error
	if k.sk {
		blob, err = sshsig.SignSK(k.priv, "ssh:", 0x05, 1, ns, data) // user presence and verification
	} else {
		blob, err = sshsig.Sign(k.priv, ns, data)
	}
	if err != nil {
		t.Fatal(err)
	}
	s := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(s) > 70 {
		b.WriteString(s[:70] + "\n")
		s = s[70:]
	}
	b.WriteString(s + "\n-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}

func person(id, name, party, device string) Person {
	return Person{ID: id, Name: name, Party: party, Device: device}
}

// labPlan is Noordkust's plan from the fictional test fleet, filled in.
func labPlan() *Plan {
	nk := "Noordkust"
	hw := func(id, name string) Person { return person(id, name, nk, "hardware") }
	return &Plan{Label: "Noordkust Zuivel", Profile: "customer-sites", Customer: nk, LogHost: "logs.noordkust.nl",
		ControllerHost: "ctl.noordkust.nl", ManifestDays: 365, TopologyDays: 365, Custody: "opener",
		CheckpointS: 3600, StandingS: 86400, Trust: "outside", Island: false,
		Roles: map[string]*RolePlan{
			"root":       {K: 2, UV: yes(), Holders: []Person{hw("mark", "Mark"), hw("ingrid", "Ingrid"), hw("els", "Els")}},
			"bundle":     {K: 1, Holders: []Person{person("signer", "signer host", "Delta", "software")}},
			"federation": {K: 1, UV: yes(), Holders: []Person{hw("pieter", "Pieter")}},
			"release":    {K: 1, Holders: []Person{person("vendor", "Jumpcheck release key", "vendor", "software")}},
			"topology": {K: 1, UV: yes(), Holders: []Person{person("sanne", "Sanne", "Delta", "hardware"),
				hw("pieter", "Pieter")}},
			"enrolment":  {K: 2, Holders: []Person{hw("ingrid", "Ingrid"), hw("ruud", "Ruud")}},
			"timereset":  {K: 1, UV: yes(), Holders: []Person{hw("mark", "Mark")}},
			"maintainer": {K: 1, UV: yes(), Holders: []Person{hw("ingrid", "Ingrid"), hw("pieter", "Pieter")}},
		},
		Issuers: []IssuerPlan{{ID: "issuer", Holder: person("issuer", "issuer host", "Delta", "software")}},
		Approvers: []ApproverPlan{
			{ID: "ingrid", Type: "fido", Subject: "ingrid", UV: true, Holder: hw("ingrid", "Ingrid")},
			{ID: "pieter", Type: "fido", Subject: "pieter", UV: true, Holder: hw("pieter", "Pieter")}},
		Openers: []OpenerPlan{{ID: "opn", Host: "opn.noordkust.nl", Admins: "Noordkust quality (Ruud)"}},
		Witnesses: []WitnessPlan{
			{ID: "nk", Name: "witness.noordkust.nl", Party: nk, Host: "wit.noordkust.nl", Admins: "Noordkust IT"},
			{ID: "delta", Name: "witness.delta.example", Party: "Delta", Host: "wit.delta.example",
				Admins: "Delta operations", Independent: true}},
		WitnessK: 2,
		Nodes:    []NodePlan{{ID: "edge-1", Group: "edge", Site: "Lelystad"}, {ID: "site-1", Group: "site", Site: "Emmen"}},
	}
}

// collectAll makes and collects every slot's key; it returns the keys by slot path.
func collectAll(t *testing.T, dir string, p *Plan) map[string]*tkey {
	t.Helper()
	keys := map[string]*tkey{}
	tmp := t.TempDir()
	for _, s := range Slots(p) {
		f := filepath.Join(tmp, s.Kind+"-"+s.ID+".pub")
		if s.Device == "x25519" {
			if err := MakeAuditKey(filepath.Join(tmp, "audit.key"), f); err != nil {
				t.Fatal(err)
			}
		} else {
			k := newKey(t, s.Path(), s.Device == "hardware")
			keys[s.Path()] = k
			if err := os.WriteFile(f, []byte(k.line()+" comment\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := CollectKey(dir, p, s.Path(), f, claimFor(t, p, s, keys[s.Path()])); err != nil {
			t.Fatalf("collect %s: %v", s.Path(), err)
		}
	}
	return keys
}

// claimFor writes the holder's key claim for slot s signed with k, or returns "" when the slot takes none.
func claimFor(t *testing.T, p *Plan, s Slot, k *tkey) string {
	t.Helper()
	if k == nil || !needsClaim(s) {
		return ""
	}
	f := filepath.Join(t.TempDir(), "claim.sig")
	if err := os.WriteFile(f, k.sign(t, NSKeyClaim, ClaimText(p, s)), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func incoming(t *testing.T, dir, chain string, serial int, ns, id string, k *tkey) {
	t.Helper()
	file := filepath.Join(dir, chain, pad4(serial)+".json")
	payload, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file+"."+id+".sig", k.sign(t, ns, payload), 0o644); err != nil {
		t.Fatal(err)
	}
}

func member(t *testing.T, dir, id, v4 string) {
	t.Helper()
	tmp := t.TempDir()
	hk, lk := newKey(t, "host-"+id, false), newKey(t, "log-"+id, false)
	os.WriteFile(filepath.Join(tmp, "h.pub"), []byte(hk.line()+"\n"), 0o644)
	os.WriteFile(filepath.Join(tmp, "l.pub"), []byte(lk.line()+"\n"), 0o644)
	if _, err := MakeMember(id, filepath.Join(tmp, "h.pub"), filepath.Join(tmp, "l.pub"), []string{v4 + ":22"},
		[]string{v4}, filepath.Join(dir, "members", id+".json")); err != nil {
		t.Fatal(err)
	}
}

// signBundle writes bundles/<node>/1.json with a minimal policy signed by the bundle key: the signer's job (build
// step 3), done by hand here so the node file can be loaded.
func signBundle(t *testing.T, dir, nodeID, group, listen string, bk *tkey, issued int64) {
	t.Helper()
	mn, mp := chainHead(dir, "manifests")
	tn, tp := chainHead(dir, "topologies")
	m, _ := objects.ParseManifest(mp)
	pol, err := jcss.Encode(jcss.Obj{"v": 1, "typ": "jumpcheck-policy-v1",
		"manifest":    jcss.Obj{"serial": mn, "digest": objects.Digest(mp)},
		"topology":    jcss.Obj{"serial": tn, "digest": objects.Digest(tp)},
		"min_version": "1.0.0", "listen": []string{listen},
		"limits": jcss.Obj{"skew_s": 60, "path_max": 4, "cert_ttl_max_s": 3600, "ticket_ttl_max_s": 86400,
			"channels_max": 16, "conns_per_pred_max": 64},
		"on_audit_full": "close", "on_stale": "serve", "on_unsynced": "serve", "pred_auth": "address",
		"approver_set": []string{}, "rules": []any{}, "deny": []any{}, "acceptances": []any{}, "holders": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	wo := jcss.Obj{"v": 1, "typ": "jumpcheck-bundle-v1", "fleet": m.Fleet, "node": nodeID,
		"group": group, "serial": 1, "issued": issued, "not_after": issued + 7*86400, "warn_after": issued + 5*86400,
		"policy_hash": objects.Digest(pol), "policy": base64.StdEncoding.EncodeToString(pol)}
	for k, v := range approve(t, dir, m.Fleet, nodeID, group, pol, newKey(t, "maintainer/ingrid", true), issued) {
		wo[k] = v
	}
	w, err := jcss.Encode(wo)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "bundles", nodeID, "1.json")
	os.MkdirAll(filepath.Dir(f), 0o755)
	blob, err := sshsig.DecodeArmor(bk.sign(t, "jumpcheck-bundle-v1", w))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(f, envelope.Encode(w, blob), 0o644)
}

func headOf(t *testing.T, st *Status, chain string) Head {
	for _, h := range st.Heads {
		if h.Chain == chain {
			return h
		}
	}
	t.Fatalf("no %s head", chain)
	return Head{}
}

// TestCeremonyEndToEnd runs day 0 on test keys: plan, keys, genesis with two of three root signatures, member
// requests, topology, a hand-signed bundle, the node file loaded by the node's own loader, the calendar over the
// result, and the record.
func TestCeremonyEndToEnd(t *testing.T) {
	dir := t.TempDir()
	p := labPlan()
	if err := SavePlan(dir, p); err != nil {
		t.Fatal(err)
	}
	p, _ = LoadPlan(dir)
	for _, f := range Check(p) {
		if f.Level == "refuse" {
			t.Fatalf("lab plan refused: %s", f.Text)
		}
	}
	if _, _, _, err := BuildManifest(dir, p, t0); err == nil || !strings.Contains(err.Error(), "keys still missing") {
		t.Fatalf("manifest without keys: %v", err)
	}
	keys := collectAll(t, dir, p)

	serial, payload, summary, err := BuildManifest(dir, p, t0)
	if err != nil {
		t.Fatal(err)
	}
	if serial != 1 || !strings.Contains(summary, "Root: 2 of 3") || !strings.Contains(summary, "Read aloud:") ||
		!strings.Contains(summary, "independent (declared in the plan, not signed)") ||
		!strings.Contains(summary, " SHA256:") {
		t.Fatalf("genesis summary:\n%s", summary)
	}
	genesis, _ := Genesis(dir)
	if genesis != objects.Digest(payload) {
		t.Fatal("genesis.txt is not the genesis digest")
	}
	// CT-13: show describes the file from its bytes alone, with the same digest to read aloud.
	shown, err := Show(filepath.Join(dir, "manifests", "0001.json"), "")
	if err != nil || !strings.Contains(shown, "This is the genesis") || !strings.Contains(shown, aloud(genesis)) ||
		!strings.Contains(shown, "root: 2 of 3, PIN or biometric:\n    SHA256:") {
		t.Fatalf("show: %v\n%s", err, shown)
	}
	if strings.Index(shown, "root:") > strings.Index(shown, "bundle:") {
		t.Errorf("show: root is not the first role (UX run U4):\n%s", shown)
	}
	// U4: with the holder's own key, show marks it and names the roles; with a stranger's key it says so.
	rootKeys, _ := filepath.Glob(filepath.Join(dir, "keys", "root", "*.pub"))
	if len(rootKeys) == 0 {
		t.Fatal("no collected root key")
	}
	if mine, err := Show(filepath.Join(dir, "manifests", "0001.json"), rootKeys[0]); err != nil ||
		!strings.Contains(mine, "<- your key") || !strings.Contains(mine, "is in: root (2 of 3 sign)") {
		t.Errorf("show -key: %v\n%s", err, mine)
	}
	stranger := filepath.Join(t.TempDir(), "stranger.pub")
	sk, _, _ := ed25519.GenerateKey(nil)
	sp, _ := ssh.NewPublicKey(sk)
	if err := os.WriteFile(stranger, ssh.MarshalAuthorizedKey(sp), 0o644); err != nil {
		t.Fatal(err)
	}
	if other, err := Show(filepath.Join(dir, "manifests", "0001.json"), stranger); err != nil ||
		!strings.Contains(other, "IS NOT IN THIS MANIFEST") {
		t.Errorf("show -key with a stranger's key: %v\n%s", err, other)
	}
	if _, err := Show(filepath.Join(dir, "plan.json"), ""); err == nil {
		t.Fatal("show accepted a file that is not a manifest or topology")
	}
	// CT-6: the pin comes from outside the directory, typed as read aloud.
	hex := strings.TrimPrefix(genesis, "sha256:")
	spaced := ""
	for i := 0; i < 64; i += 4 {
		spaced += strings.ToUpper(hex[i:i+4]) + " "
	}
	if err := CheckPin(dir, spaced); err != nil {
		t.Fatalf("pin typed in groups: %v", err)
	}
	if err := CheckPin(dir, ""); err == nil || !strings.Contains(err.Error(), "-genesis") {
		t.Fatalf("missing pin: %v", err)
	}
	if err := CheckPin(dir, "sha256:"+strings.Repeat("0", 64)); err == nil ||
		!strings.Contains(err.Error(), "another fleet") {
		t.Fatalf("wrong pin: %v", err)
	}
	if err := CheckPin(dir, "1234"); err == nil || !strings.Contains(err.Error(), "not a genesis digest") {
		t.Fatalf("short pin: %v", err)
	}
	if err := CheckPin(t.TempDir(), ""); err != nil {
		t.Fatalf("before the genesis there is nothing to pin: %v", err)
	}

	// One root signature: the genesis waits. A signature by a non-root key is refused and kept aside.
	incoming(t, dir, "manifests", 1, NSManifest, "mark", keys["root/mark"])
	incoming(t, dir, "manifests", 1, NSManifest, "pieter", keys["federation/pieter"])
	st, err := Collect(dir, p)
	if err != nil {
		t.Fatal(err)
	}
	if h := headOf(t, st, "manifests"); h.Done || !strings.Contains(h.Waiting, "1 of the 2") {
		t.Fatalf("genesis with one signature: %+v", h)
	}
	if _, err := os.Stat(filepath.Join(dir, "manifests", "0001.json.pieter.sig.refused")); err != nil {
		t.Fatal("the federation key's signature was not refused")
	}
	incoming(t, dir, "manifests", 1, NSManifest, "ingrid", keys["root/ingrid"])
	incoming(t, dir, "manifests", 1, NSManifest, "mark2", keys["root/mark"]) // a second copy of Mark's
	if st, err = Collect(dir, p); err != nil {
		t.Fatal(err)
	}
	h := headOf(t, st, "manifests")
	if !h.Done || strings.Join(h.Signers, ",") != "Ingrid (Noordkust),Mark (Noordkust)" {
		t.Fatalf("genesis after two root signatures: %+v notes %v", h, st.Notes)
	}
	if _, err := os.Stat(filepath.Join(dir, "manifests", "0001.json.sig.3")); err == nil ||
		!strings.Contains(strings.Join(st.Notes, "\n"), "had signed already") {
		t.Fatalf("a second signature by Mark was filed: %v", st.Notes)
	}
	// CT-16: a junk file filed after a gap neither hides nor breaks the good signatures.
	junk := filepath.Join(dir, "manifests", "0001.json.sig.5")
	os.WriteFile(junk, []byte("not a signature"), 0o644)
	if st, err = Collect(dir, p); err != nil || !headOf(t, st, "manifests").Done {
		t.Fatalf("genesis with a junk signature file: %v", err)
	}
	os.Remove(junk)

	if _, _, _, err := BuildTopology(dir, p, t0+3600); err == nil || !strings.Contains(err.Error(), "member request") {
		t.Fatalf("topology without member requests: %v", err)
	}
	member(t, dir, "edge-1", "10.0.1.10")
	member(t, dir, "site-1", "10.0.2.10")
	_, tpay, tsum, err := BuildTopology(dir, p, t0+3600)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tsum, "edge-1 (Lelystad, group edge) joins") || !strings.Contains(tsum, "log key SHA256:") ||
		!strings.Contains(tsum, "Read aloud:") {
		t.Fatalf("topology summary:\n%s", tsum)
	}
	if ts, err := Show(filepath.Join(dir, "topologies", "0001.json"), ""); err != nil ||
		!strings.Contains(ts, "edge-1, group edge: listens on 10.0.1.10") || !strings.Contains(ts, "Read aloud:") {
		t.Fatalf("show topology: %v\n%s", err, ts)
	}
	// CT-12: against itself every member is unchanged; with only edge-1's log key different, edge-1 changes.
	if s := topologySummary(p, tpay, tpay); !strings.Contains(s, "edge-1 (Lelystad, group edge) unchanged") {
		t.Fatalf("same topology:\n%s", s)
	}
	tv, _ := objects.TopologyOf(tpay)
	var oldLog string
	for _, m := range tv.Members {
		if m.Node == "edge-1" {
			oldLog = vkey(m.LogKey.Name, objects.VkeyLog, m.LogKey.Raw)
		}
	}
	other := newKey(t, "other-log", false)
	prev := []byte(strings.Replace(string(tpay), oldLog,
		vkey(strings.SplitN(oldLog, "+", 2)[0], objects.VkeyLog, other.priv.Public().(ed25519.PublicKey)), 1))
	if bytes.Equal(prev, tpay) {
		t.Fatal("log key not found in the topology payload")
	}
	if s := topologySummary(p, prev, tpay); !strings.Contains(s, "edge-1 (Lelystad, group edge) changes") {
		t.Fatalf("log key change hidden:\n%s", s)
	}
	incoming(t, dir, "topologies", 1, NSTopology, "sanne", keys["topology/sanne"])
	if st, err = Collect(dir, p); err != nil || !headOf(t, st, "topologies").Done {
		t.Fatalf("topology: %v %+v", err, st)
	}

	out := filepath.Join(t.TempDir(), "node.json")
	if err := NodeFile(dir, p, "edge-1", 60, t0+7300, out); err == nil || !strings.Contains(err.Error(), "no bundle") {
		t.Fatalf("node file without a bundle: %v", err)
	}
	signBundle(t, dir, "edge-1", "edge", "10.0.1.10:22", keys["bundle/signer"], t0+7200)
	if err := NodeFile(dir, p, "edge-1", 60, t0+7300, out); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if _, err := node.Load(b, t0+7300); err != nil {
		t.Fatalf("the node refuses the node file: %v", err)
	}

	due, err := objects.Calendar(os.DirFS(dir), genesis, t0+7300, []int{60, 30, 7})
	if err != nil {
		t.Fatalf("calendar: %v", err)
	}
	var names []string
	for _, d := range due {
		names = append(names, d.What)
	}
	if !strings.Contains(strings.Join(names, ","), "manifest") {
		t.Fatalf("calendar misses the manifest: %v", names)
	}

	md, err := WriteRecord(dir, p, "genesis", []string{"Mark", "Ingrid", "Sanne", "Ruud"}, "", t0+7300, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, genesis) || strings.Contains(md, "NOT COMPLETE") || !strings.Contains(md, "| root/mark |") ||
		strings.Contains(md, "REHEARSAL") {
		t.Fatalf("record:\n%s", md)
	}
	// CT-17: a second record the same day keeps the first. CT-19: a rehearsal says so.
	if md2, err := WriteRecord(dir, p, "genesis", []string{"Mark"}, "rehearsal", t0+7400, true); err != nil ||
		!strings.Contains(md2, "REHEARSAL") {
		t.Fatalf("second record: %v\n%s", err, md2)
	}
	day := time.Unix(t0+7300, 0).UTC().Format("2006-01-02")
	first, _ := os.ReadFile(filepath.Join(dir, "records", day+"-genesis.md"))
	if string(first) != md {
		t.Fatal("the first record was overwritten")
	}
	if _, err := os.Stat(filepath.Join(dir, "records", day+"-genesis-2.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteRecord(dir, p, "genesis", []string{"Mark | evil"}, "", t0+7400, false); err == nil {
		t.Fatal("a pipe in present was accepted")
	}
}

// TestManifestSerialTwo adds an approver at a second root ceremony: serial 2 chains to the genesis and needs the
// root threshold.
func TestManifestSerialTwo(t *testing.T) {
	dir := t.TempDir()
	p := labPlan()
	SavePlan(dir, p)
	keys := collectAll(t, dir, p)
	if _, _, _, err := BuildManifest(dir, p, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := BuildManifest(dir, p, t0+60); err == nil || !strings.Contains(err.Error(), "not finished") {
		t.Fatalf("serial 2 before the genesis is signed: %v", err)
	}
	incoming(t, dir, "manifests", 1, NSManifest, "mark", keys["root/mark"])
	incoming(t, dir, "manifests", 1, NSManifest, "els", keys["root/els"])
	p.Approvers = append(p.Approvers, ApproverPlan{ID: "nacht", Type: "fido", Subject: "nacht", UV: true,
		Holder: person("nacht", "Night shift lead", "Noordkust", "hardware")})
	SavePlan(dir, p)
	f := filepath.Join(t.TempDir(), "n.pub")
	nk := newKey(t, "nacht", true)
	os.WriteFile(f, []byte(nk.line()+"\n"), 0o644)
	ns, _ := FindSlot(p, "approver/nacht")
	if _, err := CollectKey(dir, p, "approver/nacht", f, claimFor(t, p, ns, nk)); err != nil {
		t.Fatal(err)
	}
	serial, _, sum, err := BuildManifest(dir, p, t0+86400)
	if err != nil || serial != 2 || !strings.Contains(sum, "Read aloud") || strings.Contains(sum, "fleet's pin") {
		t.Fatalf("serial 2: %d %v\n%s", serial, err, sum)
	}
	incoming(t, dir, "manifests", 2, NSManifest, "ingrid", keys["root/ingrid"])
	st, _ := Collect(dir, p)
	if headOf(t, st, "manifests").Done {
		t.Fatal("serial 2 verified with one root signature")
	}
	incoming(t, dir, "manifests", 2, NSManifest, "els", keys["root/els"])
	st, _ = Collect(dir, p)
	if h := headOf(t, st, "manifests"); !h.Done || h.Serial != 2 {
		t.Fatalf("serial 2 with two root signatures: %+v", h)
	}
}

func TestCollectKeyRefuses(t *testing.T) {
	dir := t.TempDir()
	p := labPlan()
	tmp := t.TempDir()
	soft := newKey(t, "soft", false)
	f := filepath.Join(tmp, "k.pub")
	os.WriteFile(f, []byte(soft.line()+"\n"), 0o644)
	if _, err := CollectKey(dir, p, "root/mark", f, ""); err == nil || !strings.Contains(err.Error(), "software key") {
		t.Fatalf("software key in a hardware slot: %v", err)
	}
	bs, _ := FindSlot(p, "bundle/signer")
	is, _ := FindSlot(p, "issuer/issuer")
	// CT-7: no claim, a claim for another slot, a claim by another key: refused.
	if _, err := CollectKey(dir, p, "bundle/signer", f, ""); err == nil || !strings.Contains(err.Error(), "-claim") {
		t.Fatalf("no claim: %v", err)
	}
	if _, err := CollectKey(dir, p, "bundle/signer", f, claimFor(t, p, is, soft)); err == nil ||
		!strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("claim for another slot: %v", err)
	}
	if _, err := CollectKey(dir, p, "bundle/signer", f, claimFor(t, p, bs, newKey(t, "msp", false))); err == nil ||
		!strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("claim by another key: %v", err)
	}
	if _, err := CollectKey(dir, p, "bundle/signer", f, claimFor(t, p, bs, soft)); err != nil {
		t.Fatal(err)
	}
	if len(Missing(dir, p)) == 0 || inMissing(Missing(dir, p), "bundle/signer") {
		t.Fatal("bundle/signer with its claim is not collected")
	}
	// A claim file replaced afterwards makes the key missing again.
	os.WriteFile(claimPath(dir, bs), []byte("junk"), 0o644)
	if !inMissing(Missing(dir, p), "bundle/signer") {
		t.Fatal("a broken claim file still counts as collected")
	}
	if _, err := CollectKey(dir, p, "issuer/issuer", f, claimFor(t, p, is, soft)); err == nil ||
		!strings.Contains(err.Error(), "bundle/signer") {
		t.Fatalf("one key in two slots: %v", err)
	}
	if _, err := CollectKey(dir, p, "root/nobody", f, ""); err == nil {
		t.Fatal("a slot outside the plan was accepted")
	}
}

func inMissing(m []Slot, path string) bool {
	for _, s := range m {
		if s.Path() == path {
			return true
		}
	}
	return false
}

func TestCheckRefuses(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Plan)
		want string
	}{
		{"maintainer at the MSP", func(p *Plan) { p.Roles["maintainer"].Holders[1].Party = "Delta" }, "no longer decide"},
		{"witnesses one admin team", func(p *Plan) { p.Witnesses[1].Admins = "noordkust it" }, "same people"},
		{"witness on the controller", func(p *Plan) { p.Witnesses[0].Host = "ctl.noordkust.nl" }, "its own log"},
		{"outside trust, internal quorum", func(p *Plan) { p.Witnesses[1].Independent = false }, "without any independent"},
		{"one person adds nodes and people", func(p *Plan) {
			p.Roles["topology"] = &RolePlan{K: 1, UV: yes(), Holders: []Person{person("ruud", "Ruud", "Noordkust", "hardware")}}
			p.Roles["enrolment"] = &RolePlan{K: 1, Holders: []Person{person("ruud", "Ruud", "Noordkust", "hardware")}}
		}, "alone can both"},
		{"root on software", func(p *Plan) { p.Roles["root"].Holders[0].Device = "software" }, "hardware key"},
		{"k above holders", func(p *Plan) { p.Roles["root"].K = 4 }, "k is 4"},
		{"bad log host", func(p *Plan) { p.LogHost = "localhost" }, "two labels"},
		{"opener without admins", func(p *Plan) { p.Openers[0].Admins = "" }, "administers"},
		{"one person enrols and approves", func(p *Plan) {
			p.Roles["enrolment"] = &RolePlan{K: 1, Holders: []Person{p.Roles["maintainer"].Holders[0]}}
		}, "enrol people (enrolment) and approve"},
	}
	for _, c := range cases {
		p := labPlan()
		c.edit(p)
		found := false
		for _, f := range Check(p) {
			if f.Level == "refuse" && strings.Contains(f.Text, c.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no refusal containing %q in %v", c.name, c.want, Check(p))
		}
	}
	for _, prof := range []string{"customer", "customer-sites", "vendor"} {
		p, err := NewPlan(prof, "x", "Acme", "logs.acme.example")
		if err != nil || !refused(Check(p)) {
			t.Errorf("profile %s: an unfilled template must be refused (%v)", prof, err)
		}
	}
}

// TestRoleUV: PIN by default on the roles that change who controls access; turning it off is a warning (CT-14).
func TestRoleUV(t *testing.T) {
	p := labPlan()
	for _, r := range []string{"root", "topology", "enrolment", "timereset", "maintainer"} {
		if !RoleUV(r, &RolePlan{}) {
			t.Errorf("%s: uv not on by default", r)
		}
	}
	if RoleUV("bundle", &RolePlan{}) || RoleUV("federation", &RolePlan{}) {
		t.Error("uv on by default for a role that does not need it")
	}
	no := false
	p.Roles["root"].UV = &no
	found := false
	for _, f := range Check(p) {
		if f.Level == "warn" && strings.Contains(f.Text, "presence only") {
			found = true
		}
	}
	if !found {
		t.Errorf("uv off on root without a warning: %v", Check(p))
	}
}

// U8: member refuses an address the node would refuse, naming the node and the field.
func TestMemberRefusesDocumentationAddress(t *testing.T) {
	tmp := t.TempDir()
	hk, lk := newKey(t, "host-x", false), newKey(t, "log-x", false)
	os.WriteFile(filepath.Join(tmp, "h.pub"), []byte(hk.line()+"\n"), 0o644)
	os.WriteFile(filepath.Join(tmp, "l.pub"), []byte(lk.line()+"\n"), 0o644)
	for _, c := range []struct{ listen, egress, field string }{
		{"203.0.113.10:22", "10.10.0.10", "listen"},
		{"10.10.0.10:22", "203.0.113.10", "egress"},
		{"10.10.0.010:22", "10.10.0.10", "listen"},
	} {
		_, err := MakeMember("edge-1", filepath.Join(tmp, "h.pub"), filepath.Join(tmp, "l.pub"), []string{c.listen},
			[]string{c.egress}, filepath.Join(tmp, "m.json"))
		if err == nil || !strings.Contains(err.Error(), "node edge-1: "+c.field) ||
			(strings.Contains(c.listen+c.egress, "203.0.113") && !strings.Contains(err.Error(), "documentation")) {
			t.Errorf("%s %s: %v", c.listen, c.egress, err)
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "m.json")); err == nil {
		t.Error("a refused member request was written")
	}
}

// approve is the owner's approval of pol for one node (SPEC-formats 5.1), signed with the maintainer key mk, as the
// approve command will make it (build step 3): its wrapper members.
func approve(t *testing.T, dir, fleet, node, group string, pol []byte, mk *tkey, issued int64) jcss.Obj {
	t.Helper()
	mn, mp := chainHead(dir, "manifests")
	pv, err := jcss.Parse(pol, jcss.Options{MaxBytes: objects.PolicyCap})
	if err != nil {
		t.Fatal(err)
	}
	entry := jcss.Obj{"node": node, "group": group, "grant": objects.Grant(pv), "deny_removed": []any{}}
	eb, _ := jcss.Encode(entry)
	root, _, err := objects.ApprovalRoot([][]byte{eb})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := jcss.Encode(jcss.Obj{"v": 1, "typ": objects.NSApproval, "fleet": fleet, "seq": 1, "issued": issued - 3600,
		"not_after": issued - 3600 + 30*86400, "manifest": jcss.Obj{"serial": mn, "digest": objects.Digest(mp)},
		"root": root, "size": 1})
	blob, err := sshsig.DecodeArmor(mk.sign(t, objects.NSApproval, p))
	if err != nil {
		t.Fatal(err)
	}
	return jcss.Obj{"approval": base64.StdEncoding.EncodeToString(envelope.Encode(p, blob)), "approval_entry": entry,
		"approval_index": 0, "approval_proof": []string{}}
}
