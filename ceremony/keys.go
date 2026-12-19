package ceremony

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"golang.org/x/crypto/ssh"
)

// Slot is one key the fleet needs: where its public half is kept (keys/<kind>/<id>.pub) and who makes it.
type Slot struct {
	Kind   string // a role name, or issuer, approver, opener, opener-log, ctl-log, witness, audit
	ID     string
	Who    string // the holder, as people say it
	Device string // hardware, software or x25519
	UV     bool
	Where  string // where the private key lives
}

// Path is the slot's name, kind/id.
func (s Slot) Path() string { return s.Kind + "/" + s.ID }

// Slots lists every key slot of the plan, in manifest order.
func Slots(p *Plan) []Slot {
	var out []Slot
	for _, lim := range roleLimits {
		r := p.Roles[lim.name]
		if r == nil {
			continue
		}
		uv := RoleUV(lim.name, r)
		for _, h := range r.Holders {
			where := h.Name + "'s hardware key"
			switch {
			case lim.name == "bundle":
				where = "the signer host, on its encrypted disk"
			case lim.name == "release":
				where = "the vendor; the public key ships with the package"
			case h.Device == "software":
				where = h.Place
			}
			out = append(out, Slot{lim.name, h.ID, personLabel(h), h.Device, uv, where})
		}
	}
	for _, is := range p.Issuers {
		out = append(out, Slot{"issuer", is.ID, personLabel(is.Holder), is.Holder.Device, false, "the issuer host"})
	}
	for _, a := range p.Approvers {
		out = append(out, Slot{"approver", a.ID, personLabel(a.Holder), a.Holder.Device, a.UV,
			a.Holder.Name + "'s hardware key"})
	}
	for _, o := range p.Openers {
		out = append(out, Slot{"opener", o.ID, "opener " + o.ID, "software", false, "the opener host " + o.Host},
			Slot{"opener-log", o.ID, "opener " + o.ID + " log", "software", false, "the opener host " + o.Host})
	}
	out = append(out, Slot{"ctl-log", "ctl", "the controller's log", "software", false,
		"the controller host " + p.ControllerHost})
	for _, w := range p.Witnesses {
		out = append(out, Slot{"witness", w.ID, "witness " + w.ID + " (" + w.Party + ")", "software", false,
			"the witness host " + w.Host})
	}
	if p.Custody != "keyless" && len(p.Openers) > 0 {
		out = append(out, Slot{"audit", "audit", "the audit key", "x25519", false, "the opener host " + p.Openers[0].Host})
	} else {
		out = append(out, Slot{"audit", "audit", "the audit key", "x25519", false, "nobody (custody keyless): " +
			"make it, keep only the public half, destroy the private half"})
	}
	return out
}

func personLabel(h Person) string { return withParty(h.Name, h.Party) }

// withParty is "Name (Party)", once: a plan that already writes the party into the name ("Sanne (Delta IT)") does
// not get it twice (UX run U7).
func withParty(name, party string) string {
	if party == "" || strings.HasSuffix(strings.ToLower(strings.TrimSpace(name)), "("+strings.ToLower(party)+")") {
		return name
	}
	return name + " (" + party + ")"
}

// FindSlot returns the slot named kind/id.
func FindSlot(p *Plan, path string) (Slot, bool) {
	for _, s := range Slots(p) {
		if s.Path() == path {
			return s, true
		}
	}
	return Slot{}, false
}

func pubPath(dir string, s Slot) string { return filepath.Join(dir, "keys", s.Kind, s.ID+".pub") }

// NSKeyClaim is the SSHSIG namespace of a key claim: the holder's own signature, with the new key, over the slot it
// is for (red team CT-7). Whoever runs `keys -slot` cannot put someone else's key under a holder's name, nor their
// own key under someone else's: the claim must verify with the key collected.
const NSKeyClaim = "jumpcheck-keyclaim-v1"

// ClaimText is what the holder signs for a slot.
func ClaimText(p *Plan, s Slot) []byte {
	return []byte("jumpcheck key claim v1\nfleet: " + p.Label + "\nlog host: " + p.LogHost + "\nslot: " + s.Path() +
		"\nholder: " + s.Who + "\n")
}

// needsClaim: every signing key needs a claim but the vendor's release key (shipped with the package, red team
// CT-15) and the X25519 audit key, which cannot sign.
func needsClaim(s Slot) bool { return s.Device != "x25519" && s.Kind != "release" }

func claimPath(dir string, s Slot) string {
	return filepath.Join(dir, "keys", s.Kind, s.ID+".claim.sig")
}
func claimTextPath(dir string, s Slot) string {
	return filepath.Join(dir, "keys", "claims", s.Kind+"-"+s.ID+".txt")
}

// WriteClaimTexts writes keys/claims/<kind>-<id>.txt for every slot that needs a claim, for the holders to sign.
// The file is a convenience: the claim is checked against ClaimText, never against the file.
func WriteClaimTexts(dir string, p *Plan) error {
	for _, s := range Slots(p) {
		if needsClaim(s) {
			if err := writeAtomic(claimTextPath(dir, s), ClaimText(p, s)); err != nil {
				return err
			}
		}
	}
	return nil
}

func verifyClaim(p *Plan, s Slot, k *objects.Key, armored []byte) error {
	blob, err := sshsig.DecodeArmor(armored)
	if err != nil {
		return fmt.Errorf("the key claim for %s is not an SSH signature: %w", s.Path(), err)
	}
	uv := func(ssh.PublicKey) bool { return s.UV }
	o := sshsig.Options{UVRequired: uv}
	if _, err := sshsig.Verify(blob, ClaimText(p, s), NSKeyClaim, []ssh.PublicKey{k.Pub}, o); err != nil {
		return fmt.Errorf("the key claim for %s does not verify with this key (%v): the holder signs "+
			"keys/claims/%s-%s.txt with the new key on their own device", s.Path(), err, s.Kind, s.ID)
	}
	return nil
}

// KeygenCommand is what the holder runs to make the slot's key.
func KeygenCommand(dir string, s Slot) string {
	file := "jumpcheck-" + s.Kind + "-" + s.ID
	dir = filepath.ToSlash(dir)
	collect := fmt.Sprintf("jumpcheck-ceremony keys -dir %s -slot %s -pub %s.pub", dir, s.Path(), file)
	if s.Device == "x25519" {
		return fmt.Sprintf("1. on %s: jumpcheck-ceremony keys -audit-out /etc/jumpcheck/audit.key -audit-pub %s.pub\n"+
			"    2. then: %s", s.Where, file, collect)
	}
	if s.Kind == "release" {
		return "1. copy the release public key shipped with the package to " + file + ".pub\n    2. then: " + collect
	}
	gen := fmt.Sprintf("ssh-keygen -t ed25519 -N '' -C 'jumpcheck %s' -f %s", s.Path(), file)
	if s.Device == "hardware" {
		opt := ""
		if s.UV {
			opt = " -O verify-required"
		}
		gen = fmt.Sprintf("ssh-keygen -t ed25519-sk%s -C 'jumpcheck %s' -f %s", opt, s.Path(), file)
	}
	// The claim text is made on the coordinator's workstation; the holder signs it on their own device, so the
	// instruction names the file to send them and the files to send back (UX run U2).
	text := filepath.ToSlash(claimTextPath(dir, s))
	base := filepath.Base(text)
	return fmt.Sprintf("1. on %s: %s\n    2. send the holder %s; they sign it with the new key:\n"+
		"       ssh-keygen -Y sign -n %s -f %s %s\n    3. they send back %s.pub and %s.sig; then run:\n       %s -claim %s.sig",
		s.Where, gen, text, NSKeyClaim, file, base, file, base, collect, base)
}

// HolderGroups groups slots by holder id (a person's id, or a service's), in first-seen order, for the
// "who still owes which key" view (UX run U1, U3).
func HolderGroups(slots []Slot) (ids []string, by map[string][]Slot) {
	by = map[string][]Slot{}
	for _, s := range slots {
		if _, ok := by[s.ID]; !ok {
			ids = append(ids, s.ID)
		}
		by[s.ID] = append(by[s.ID], s)
	}
	return ids, by
}

// CollectKey checks a public key file for a slot, with the holder's key claim (claimFile) for every slot that needs
// one, and stores both under keys/.
func CollectKey(dir string, p *Plan, path, file, claimFile string) (Slot, error) {
	s, ok := FindSlot(p, path)
	if !ok {
		return s, fmt.Errorf("no slot %s in the plan: run `jumpcheck-ceremony keys -dir %s` for the list", path, dir)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return s, err
	}
	line := strings.TrimSpace(string(b))
	if s.Device == "x25519" {
		raw, err := base64.StdEncoding.Strict().DecodeString(line)
		kem := hpke.DHKEM(ecdh.X25519())
		if len(raw) == 1216 {
			kem = hpke.MLKEM768X25519() // J11: the hybrid key the ceremony makes
		}
		if err == nil {
			_, err = kem.NewPublicKey(raw)
		}
		if err != nil {
			return s, fmt.Errorf("%s: not an audit public key (base64 of 1216 bytes for MLKEM768-X25519, or 32 for "+
				"X25519); make it with `jumpcheck-ceremony keys -audit-out ... -audit-pub ...`", file)
		}
		return s, writeAtomic(pubPath(dir, s), []byte(line+"\n"))
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return s, fmt.Errorf("%s: not an OpenSSH public key line", file)
	}
	k, err := objects.ParseKey(f[0] + " " + f[1])
	if err != nil {
		return s, fmt.Errorf("%s: the key fails the format's key rules (an Ed25519 or sk-ssh-ed25519 key with an "+
			"ssh: application): %w", file, err)
	}
	sk := strings.HasPrefix(f[0], "sk-")
	if s.Device == "hardware" && !sk {
		return s, fmt.Errorf("%s is a software key, but the plan puts %s on a hardware key: make it with "+
			"ssh-keygen -t ed25519-sk", file, s.Path())
	}
	if s.Device == "software" && sk {
		return s, fmt.Errorf("%s is a hardware key, but %s is a software key on a host (%s)", file, s.Path(), s.Where)
	}
	if other := keyInUse(dir, p, k.Raw, s); other != "" {
		return s, fmt.Errorf("this key is already in slot %s: one key may hold one slot only (SPEC-formats 4.1); "+
			"make a separate key for %s", other, s.Path())
	}
	if needsClaim(s) {
		if claimFile == "" {
			return s, fmt.Errorf("%s needs the holder's key claim (-claim): they sign keys/claims/%s-%s.txt with "+
				"the new key, so the record can show the key is theirs", s.Path(), s.Kind, s.ID)
		}
		cb, err := readCapped(claimFile)
		if err != nil {
			return s, err
		}
		if err := verifyClaim(p, s, k, cb); err != nil {
			return s, err
		}
		if err := writeAtomic(claimPath(dir, s), cb); err != nil {
			return s, err
		}
	}
	return s, writeAtomic(pubPath(dir, s), []byte(k.Line+"\n"))
}

// keyInUse returns the slot that already holds the raw key, other than s.
func keyInUse(dir string, p *Plan, raw []byte, s Slot) string {
	for _, o := range Slots(p) {
		if o.Path() == s.Path() || o.Device == "x25519" {
			continue
		}
		if k, err := ReadKey(dir, o); err == nil && string(k.Raw) == string(raw) {
			return o.Path()
		}
	}
	return ""
}

// ReadKey reads a collected SSH public key.
func ReadKey(dir string, s Slot) (*objects.Key, error) {
	b, err := os.ReadFile(pubPath(dir, s))
	if err != nil {
		return nil, fmt.Errorf("key %s not collected yet", s.Path())
	}
	return objects.ParseKey(strings.TrimSpace(string(b)))
}

// readAudit reads the collected audit public key.
func readAudit(dir string, s Slot) (string, error) {
	b, err := os.ReadFile(pubPath(dir, s))
	if err != nil {
		return "", fmt.Errorf("key %s not collected yet", s.Path())
	}
	return strings.TrimSpace(string(b)), nil
}

// Missing lists the slots whose public key is not collected.
func Missing(dir string, p *Plan) []Slot {
	var out []Slot
	for _, s := range Slots(p) {
		if _, err := os.Stat(pubPath(dir, s)); err != nil {
			out = append(out, s)
			continue
		}
		if needsClaim(s) { // a key without a claim that verifies is not collected (CT-7)
			k, err := ReadKey(dir, s)
			cb, cerr := readCapped(claimPath(dir, s))
			if err != nil || cerr != nil || verifyClaim(p, s, k, cb) != nil {
				out = append(out, s)
			}
		}
	}
	return out
}

// MakeAuditKey writes a new audit key of the hybrid KEM MLKEM768-X25519 (J11): the private key (its 32-byte seed,
// in the form jumpcheck-opener -audit-key reads) and the public key (base64 of 1216 bytes), each atomically, the
// private one readable by its owner only.
func MakeAuditKey(privFile, pubFile string) error {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	k, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return err
	}
	if err := writeAtomicMode(privFile, []byte(objects.FormatAuditPrivate(objects.AuditKEMHybrid, seed)), 0o600); err != nil {
		return err
	}
	return writeAtomic(pubFile, []byte(base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())+"\n"))
}

// vkey renders a signed-note verifier key: name + "+" + key id + "+" + base64(kind || key) (section 11).
func vkey(name string, kind byte, raw []byte) string {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0x0a, kind})
	h.Write(raw)
	return name + "+" + hex.EncodeToString(h.Sum(nil)[:4]) + "+" +
		base64.StdEncoding.EncodeToString(append([]byte{kind}, raw...))
}

// Holders maps each collected key (raw Ed25519 point) to the person or service that holds it, for summaries and
// signature attribution.
func Holders(dir string, p *Plan) map[string]string {
	out := map[string]string{}
	for _, s := range Slots(p) {
		if s.Device == "x25519" {
			continue
		}
		if k, err := ReadKey(dir, s); err == nil {
			out[string(k.Raw)] = s.Who
		}
	}
	return out
}

func writeAtomic(path string, b []byte) error { return writeAtomicMode(path, b, 0o644) }

func writeAtomicMode(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
