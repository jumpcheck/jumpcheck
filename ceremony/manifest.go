package ceremony

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"golang.org/x/crypto/ssh"
)

// Namespaces of the objects the ceremony makes.
const (
	NSManifest = "jumpcheck-manifest-v1"
	NSTopology = "jumpcheck-topology-v1"
)

func pad4(n int) string { return fmt.Sprintf("%04d", n) }

// chainHead returns the highest serial present in a chain directory and its payload, or 0.
func chainHead(dir, chain string) (int, []byte) {
	n := 0
	var last []byte
	for s := 1; ; s++ {
		b, err := os.ReadFile(filepath.Join(dir, chain, pad4(s)+".json"))
		if err != nil {
			return n, last
		}
		n, last = s, b
	}
}

// Genesis returns the pinned genesis digest written at the genesis ceremony.
func Genesis(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "genesis.txt"))
	if err != nil {
		return "", fmt.Errorf("no genesis.txt: make the genesis manifest first (%w)", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// NormPin reads a genesis digest as people type it: with or without "sha256:", spaces between groups allowed, any
// case. It returns "sha256:<64 hex>" or "" when it is not one.
func NormPin(s string) string {
	h := strings.ToLower(strings.Join(strings.Fields(s), ""))
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) != 64 {
		return ""
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return "sha256:" + h
}

// CheckPin compares the genesis digest the holders agreed on (read aloud, from the contract annex) with the fleet
// directory's genesis.txt. The directory is not trusted to name its own genesis (red team CT-6): every step after
// the genesis ceremony takes the pin from outside it. Before the genesis exists there is nothing to compare.
func CheckPin(dir, pin string) error {
	if _, err := os.Stat(filepath.Join(dir, "genesis.txt")); os.IsNotExist(err) {
		return nil
	}
	got, err := Genesis(dir)
	if err != nil {
		return err
	}
	if pin == "" {
		return fmt.Errorf("this fleet has a genesis: give the digest that was read aloud at the genesis ceremony " +
			"with -genesis (or JUMPCHECK_GENESIS); the tools do not take it from the fleet directory")
	}
	want := NormPin(pin)
	if want == "" {
		return fmt.Errorf("-genesis is not a genesis digest: 64 hex characters, optionally after sha256:")
	}
	if want != got {
		return fmt.Errorf("the fleet directory's genesis %s is not the pinned genesis %s: this is another fleet, "+
			"or the directory was replaced. Stop and ask the root holders", groups4(got), groups4(want))
	}
	return nil
}

func groups4(d string) string {
	h := strings.TrimPrefix(d, "sha256:")
	if len(h) < 16 {
		return d
	}
	return h[:4] + " " + h[4:8] + " ... " + h[len(h)-8:len(h)-4] + " " + h[len(h)-4:]
}

// BuildManifest makes the next manifest payload from the plan and the collected keys: the genesis (serial 1) when
// the fleet has none, else serial n+1 with prev. It checks the payload with the node's member rules and writes
// manifests/NNNN.json, its summary, and for the genesis genesis.txt.
func BuildManifest(dir string, p *Plan, now int64) (serial int, payload []byte, summary string, err error) {
	if fs := Check(p); refused(fs) {
		return 0, nil, "", fmt.Errorf("the plan has refusals: run `jumpcheck-ceremony check -dir %s`", dir)
	}
	if miss := Missing(dir, p); len(miss) > 0 {
		names := make([]string, len(miss))
		for i, s := range miss {
			names[i] = s.Path()
		}
		return 0, nil, "", fmt.Errorf("keys still missing: %s (run `jumpcheck-ceremony keys -dir %s`)",
			strings.Join(names, ", "), dir)
	}
	prevN, prev := chainHead(dir, "manifests")
	if prevN > 0 {
		if ok, why := signedEnough(dir, "manifests", prevN); !ok {
			return 0, nil, "", fmt.Errorf("manifest %d is not finished (%s): collect its signatures first", prevN, why)
		}
	}
	m := jcss.Obj{"v": 1, "typ": NSManifest, "serial": prevN + 1, "issued": now,
		"not_after": now + int64(p.ManifestDays)*86400, "min_ns": 1, "custody": p.Custody,
		"checkpoint_interval_s": p.CheckpointS, "standing_after_s": p.StandingS}
	slots := Slots(p)
	keyOf := func(kind, id string) *objects.Key {
		for _, s := range slots {
			if s.Kind == kind && s.ID == id {
				k, _ := ReadKey(dir, s)
				return k
			}
		}
		return nil
	}
	var rootRole *objects.Role
	for _, lim := range roleLimits {
		r := p.Roles[lim.name]
		if r == nil {
			continue
		}
		var lines []string
		role := &objects.Role{K: r.K}
		for _, h := range r.Holders {
			k := keyOf(lim.name, h.ID)
			lines = append(lines, k.Line)
			role.Keys = append(role.Keys, k)
		}
		sort.Strings(lines)
		ro := jcss.Obj{"k": r.K, "keys": lines}
		if uv := RoleUV(lim.name, r); uv || r.UV != nil {
			ro["uv"] = uv
		}
		m[lim.name] = ro
		if lim.name == "root" {
			rootRole = role
		}
	}
	fleet := objects.FleetID(rootRole)
	if prevN > 0 {
		pm, err := objects.ParseManifest(prev)
		if err != nil {
			return 0, nil, "", fmt.Errorf("manifest %d: %w", prevN, err)
		}
		fleet = pm.Fleet
		m["prev"] = objects.Digest(prev)
	}
	origin := p.LogHost + "/jumpcheck/" + fleet
	m["fleet"], m["log_origin"] = fleet, origin
	var issuers, approvers, openers []any
	for _, is := range p.Issuers {
		issuers = append(issuers, jcss.Obj{"id": is.ID, "ca": keyOf("issuer", is.ID).Line})
	}
	for _, a := range p.Approvers {
		approvers = append(approvers, jcss.Obj{"id": a.ID, "type": a.Type, "subject": a.Subject,
			"key": keyOf("approver", a.ID).Line, "uv": a.UV})
	}
	m["issuers"], m["approvers"] = issuers, approvers
	if p.Custody != "keyless" {
		for _, o := range p.Openers {
			openers = append(openers, jcss.Obj{"id": o.ID, "key": keyOf("opener", o.ID).Line,
				"log_vkey": vkey(origin+"/"+o.ID, objects.VkeyLog, keyOf("opener-log", o.ID).Raw)})
		}
		m["openers"] = openers
	}
	m["ctl_log_vkey"] = vkey(origin+"/ctl", objects.VkeyLog, keyOf("ctl-log", "ctl").Raw)
	var wk []string
	var parties []any // witness_parties (draft 7): the root's declaration, shown as "declared by the fleet root"
	for _, w := range p.Witnesses {
		k := vkey(w.Name, objects.VkeyWitness, keyOf("witness", w.ID).Raw)
		wk = append(wk, k)
		trust := "internal"
		if w.Independent {
			trust = "independent"
		}
		parties = append(parties, jcss.Obj{"key": k, "party": w.Party, "trust": trust})
	}
	sort.Strings(wk)
	m["witnesses"] = jcss.Obj{"k": p.WitnessK, "keys": wk}
	m["witness_parties"] = parties
	for _, s := range slots {
		if s.Kind == "audit" {
			a, err := readAudit(dir, s)
			if err != nil {
				return 0, nil, "", err
			}
			m["audit_key"] = a
			if raw, err := base64.StdEncoding.Strict().DecodeString(a); err == nil && len(raw) != 32 {
				m["audit_kem"] = objects.AuditKEMHybrid // J11: a 32-byte key is X25519, the default
			}
		}
	}
	payload, err = jcss.Encode(m)
	if err != nil {
		return 0, nil, "", fmt.Errorf("manifest: a plan value is not printable ASCII: %w", err)
	}
	if _, err := objects.CheckManifestPayload(payload); err != nil {
		return 0, nil, "", fmt.Errorf("the node would refuse this manifest: %w", err)
	}
	serial = prevN + 1
	summary = ManifestSummary(dir, p, payload)
	base := filepath.Join(dir, "manifests", pad4(serial))
	if err := writeAtomic(base+".json", payload); err != nil {
		return 0, nil, "", err
	}
	if err := writeAtomic(base+".summary.txt", []byte(summary)); err != nil {
		return 0, nil, "", err
	}
	if serial == 1 {
		if err := writeAtomic(filepath.Join(dir, "genesis.txt"), []byte(objects.Digest(payload)+"\n")); err != nil {
			return 0, nil, "", err
		}
	}
	return serial, payload, summary, nil
}

func refused(fs []Finding) bool {
	for _, f := range fs {
		if f.Level == "refuse" {
			return true
		}
	}
	return false
}

func day(t int64) string { return time.Unix(t, 0).UTC().Format("Mon 2 Jan 2006") }

// ManifestSummary describes a manifest payload in words, naming each key's holder from the plan.
func ManifestSummary(dir string, p *Plan, payload []byte) string {
	m, err := objects.ParseManifest(payload)
	if err != nil {
		return "manifest does not parse: " + err.Error() + "\n"
	}
	holders := Holders(dir, p)
	name := func(raw []byte) string {
		if h, ok := holders[string(raw)]; ok {
			return h
		}
		return "an unknown key"
	}
	v := m.V
	num := func(k string) int64 { x, _ := v.Get(k); return int64(x.Num) }
	var b strings.Builder
	fmt.Fprintf(&b, "Fleet %s, manifest %d", p.Label, m.Serial)
	if m.Serial == 1 {
		b.WriteString(" (the genesis)")
	}
	fmt.Fprintf(&b, ", valid %s to %s.\n", day(num("issued")), day(num("not_after")))
	for _, lim := range roleLimits {
		r, ok := m.Roles[lim.name]
		if !ok {
			continue
		}
		var who []string
		for _, k := range r.Keys {
			// The fingerprint lets each holder check, with ssh-keygen -lf on their own device, that the key under
			// their name is theirs (red team CT-7).
			// One holder per line, the fingerprint after the name (UX run U10).
			who = append(who, fmt.Sprintf("    %-34s %s", name(k.Raw), ssh.FingerprintSHA256(k.Pub)))
		}
		sort.Strings(who)
		pin := ""
		if r.UV {
			pin = ", PIN or biometric on every signature"
		} else if uvRoles[lim.name] {
			pin = ", PRESENCE ONLY (no PIN): set by the plan"
		}
		fmt.Fprintf(&b, "%s: %d of %d (%s%s):\n%s\n", roleTitle(lim.name), r.K, len(r.Keys), lim.what, pin,
			strings.Join(who, "\n"))
	}
	var who []string
	for _, a := range p.Approvers {
		who = append(who, a.Holder.Name+" ("+a.Subject+")")
	}
	fmt.Fprintf(&b, "Approvers (only a root ceremony adds one): %s.\n", strings.Join(who, ", "))
	who = nil
	for _, w := range p.Witnesses {
		decl := "internal"
		if w.Independent {
			decl = "independent"
		}
		who = append(who, fmt.Sprintf("%s run by %s on %s, %s", w.Name, w.Party, w.Host, decl))
	}
	// Who runs a witness, where, and whether it is independent is in the plan, not in the signed manifest, until
	// the draft 7 declaration (red team CT-11): say so.
	fmt.Fprintf(&b, "Witnesses: %d of %d co-sign each checkpoint (signed): %s (declared in the plan, not signed).\n",
		p.WitnessK, len(p.Witnesses), strings.Join(who, "; "))
	switch p.Custody {
	case "opener":
		var o []string
		for _, x := range p.Openers {
			o = append(o, x.ID+" on "+x.Host+", administered by "+x.Admins)
		}
		fmt.Fprintf(&b, "Sealed details: only the customer's opener can read them (custody signed by the root; "+
			"hosts and administrators declared in the plan, not signed: %s).\n", strings.Join(o, "; "))
	case "single_party":
		b.WriteString("Sealed details: the operator can read them (single_party, signed by the root).\n")
	case "keyless":
		b.WriteString("Sealed details: nobody online can read them (keyless).\n")
	}
	fmt.Fprintf(&b, "Log origin (fixed for the fleet's life): %s.\n", m.Origin)
	fmt.Fprintf(&b, "Fleet id: %s\nDigest:   %s\n", m.Fleet, objects.Digest(payload))
	fmt.Fprintf(&b, "Read aloud: %s\n", aloud(objects.Digest(payload)))
	if m.Serial == 1 {
		b.WriteString("This digest is the fleet's pin: every tool asks for it. It is not a secret.\n")
	}
	b.WriteString("Each signer checks it with `jumpcheck-ceremony show <file>` on their own device before signing.\n")
	return b.String()
}

func roleTitle(r string) string {
	switch r {
	case "host_ca":
		return "Host CA"
	case "timereset":
		return "Time reset"
	}
	return strings.ToUpper(r[:1]) + r[1:]
}

// aloud groups a digest's hex in blocks of four for reading over the phone.
func aloud(d string) string {
	h := strings.TrimPrefix(d, "sha256:")
	var parts []string
	for i := 0; i < len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, " ")
}

// SignCommands tells each signer of a chain head what to run. Incoming signatures are named
// <file>.<signer id>.sig, so two signers never overwrite each other; `collect` files them.
func SignCommands(dir string, p *Plan, chain string, serial int) []string {
	ns, kind, key := NSManifest, "root", "-key jumpcheck-root-%s.pub " // a manifest lists the holder's key (U4)
	if chain == "topologies" {
		ns, kind, key = NSTopology, "topology", ""
	}
	file := filepath.ToSlash(filepath.Join(dir, chain, pad4(serial)+".json"))
	var out []string
	r := p.Roles[kind]
	if r == nil {
		return nil
	}
	for _, h := range r.Holders {
		k := key
		if k != "" {
			k = fmt.Sprintf(k, h.ID)
		}
		out = append(out, fmt.Sprintf("%s, on your own device: jumpcheck-ceremony show %s%s (compare the digest), "+
			"then ssh-keygen -Y sign -n %s -f jumpcheck-%s-%s < %s > %s.%s.sig", personLabel(h), k, file, ns, kind, h.ID,
			file, file, h.ID))
	}
	return out
}
