package objects

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Manifest constants (section 4.1, 1.6).
const (
	NSManifest       = "jumpcheck-manifest-v1"
	ManifestCap      = 262144
	ManifestMaxWin   = 400 * 86400
	WarnQuorumBelowM = "quorum_below_majority"
)

// Role is a parsed role object.
type Role struct {
	K    int
	Keys []*Key
	UV   bool
}

// Raw reports whether the role holds the raw key.
func (r *Role) Has(raw []byte) bool {
	for _, k := range r.Keys {
		if bytes.Equal(k.Raw, raw) {
			return true
		}
	}
	return false
}

// PubKeys returns the role's keys for signature verification.
func (r *Role) PubKeys() []ssh.PublicKey {
	out := make([]ssh.PublicKey, len(r.Keys))
	for i, k := range r.Keys {
		out[i] = k.Pub
	}
	return out
}

// roleV checks a role object: k, keys (a set of 1 to maxKeys keys), optional uv; kMax 0 means "up to the number of
// keys".
func roleV(maxKeys, kMax int) checker {
	s := schema{{"k", true, uintIn(0, jcss.MaxInt)}, {"keys", true, setV(1, maxKeys, keyV)}, {"uv", false, boolV}}
	return func(v *jcss.Value) error {
		if err := s.members(v); err != nil {
			return err
		}
		k, keys := num(v, "k"), int64(0)
		if m, _ := v.Get("keys"); m != nil {
			keys = int64(len(m.Arr))
		}
		max := keys
		if kMax > 0 && int64(kMax) < max {
			max = int64(kMax)
		}
		if k < 1 || k > max {
			return invalid()
		}
		return nil
	}
}

// manifestRoles are the role members with their key cap and k cap (section 4.1).
var manifestRoles = []struct {
	name          string
	req           bool
	maxKeys, kMax int
}{
	{"root", true, 5, 0}, {"bundle", true, 8, 1}, {"federation", true, 8, 1}, {"release", true, 8, 1},
	{"topology", true, 5, 0}, {"enrolment", true, 5, 0}, {"timereset", true, 4, 2},
	{"maintainer", true, 8, 2}, {"host_ca", false, 8, 1},
}

func approverV(v *jcss.Value) error {
	s := schema{{"id", true, idV()}, {"type", true, enumV("fido", "keyclerk", "agent")},
		{"subject", true, strV(jcss.DefaultStr, nil)}, {"key", false, keyV}, {"uv", true, boolV}}
	if err := s.members(v); err != nil {
		return err
	}
	typ, subj := str(v, "type"), str(v, "subject")
	_, hasKey := v.Get("key")
	switch {
	case typ == "agent" && !(strings.HasPrefix(subj, "node:") && reID.MatchString(strings.TrimPrefix(subj, "node:"))):
		return invalid()
	case typ != "agent" && !rePrinc.MatchString(subj):
		return invalid()
	case typ == "keyclerk" && hasKey, typ != "keyclerk" && !hasKey:
		return invalid()
	}
	return nil
}

// PartyLabel is the name of an organisation as people read it: 1 to 64 printable ASCII characters from letters,
// digits, space and . , & ' ( ) / -, starting with a letter or digit, no leading, trailing or double space.
func PartyLabel(s string) bool {
	if s == "" || len(s) > 64 || strings.HasSuffix(s, " ") || strings.Contains(s, "  ") {
		return false
	}
	for i, c := range s {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if i == 0 && !alnum || !alnum && !strings.ContainsRune(" .,&'()/-", c) {
			return false
		}
	}
	return true
}

// Custody values of the manifest (section 4.1, ADR-0019 OP5): who holds the audit private key, as declared.
const (
	CustodyOpener      = "opener"
	CustodySingleParty = "single_party"
	CustodyKeyless     = "keyless"
)

// openerV is one opener object: its id (also its log id), its ssh-ed25519 signing key and its log key.
func openerV(v *jcss.Value) error {
	s := schema{{"id", true, strV(jcss.DefaultStr, OpenerID)}, {"key", true, keyV}, {"log_vkey", true, vkeyV(VkeyLog)}}
	if err := s.members(v); err != nil {
		return err
	}
	if k, _ := ParseKey(str(v, "key")); k == nil || k.Pub.Type() != ssh.KeyAlgoED25519 {
		return invalid()
	}
	return nil
}

func manifestSchema() schema {
	s := schema{
		{"serial", true, serialV()}, {"prev", false, digestV()},
		{"issued", true, timeV()}, {"not_after", true, timeV()},
		{"min_ns", true, uintIn(1, 1)},
		{"issuers", true, arrayV(1, 8, objV(schema{{"id", true, idV()}, {"ca", true, keyV},
			{"webauthn_origin", false, strV(128, func(s string) bool {
				h := strings.TrimPrefix(s, "https://")
				return h != s && hostName(h, 2)
			})}}))},
		{"approvers", true, arrayV(1, 64, approverV)},
		{"read_approvers", false, arrayV(1, 8, readApproverV)}, // draft 8 J2 (10.6.1)
		{"read_approval_waived", false, boolV},                 // draft 8 J2: the fleet waives the second person
		{"keyclerk", false, objV(schema{{"broker_keys", true, setV(1, 4, keyV)}, {"records_keys", true, setV(1, 4, keyV)},
			{"profile", true, digestV()}})},
		{"webauthn", false, objV(schema{{"rp", true, strV(253, func(s string) bool { return hostName(s, 2) })}})},
		{"audit_key", true, b64V(1216, 0)},                          // its size is its audit_kem's (crossRules)
		{"audit_kem", false, enumV(AuditKEMX25519, AuditKEMHybrid)}, // J11; absent means x25519
		{"custody", true, enumV(CustodyOpener, CustodySingleParty, CustodyKeyless)},
		{"openers", false, arrayV(1, 4, openerV)},
		{"log_origin", true, strV(171, nil)},
		{"ctl_log_vkey", true, vkeyV(VkeyLog)},
		{"checkpoint_interval_s", true, uintIn(60, 86400)},
		{"standing_after_s", true, uintIn(3600, 2592000)},
		{"witnesses", true, objV(schema{{"k", true, uintIn(0, jcss.MaxInt)}, {"keys", true, setV(1, 8, witnessVkeyV)}})},
		// witness_parties (draft 7, inventory 19): the fleet root's declaration of who runs each witness. Crit "-": a
		// display fact, never a trust input (ceremony-toolset 3.3).
		{"witness_parties", false, arrayV(1, 8, objV(schema{{"key", true, witnessVkeyV},
			{"party", true, strV(64, PartyLabel)}, {"trust", true, enumV("internal", "independent")}}))},
	}
	for _, r := range manifestRoles {
		s = append(s, field{r.name, r.req, roleV(r.maxKeys, r.kMax)})
	}
	return s
}

// Opener is one manifest opener (section 4.1).
type Opener struct {
	ID  string
	Key *Key
	Log *Vkey
}

// Manifest is a parsed manifest payload.
type Manifest struct {
	Payload  []byte
	V        *jcss.Value
	Fleet    string
	Serial   uint64
	Prev     string
	Roles    map[string]*Role
	Origin   string
	Warnings []string
}

// Custody returns the declared custody mode.
func (m *Manifest) Custody() string { return str(m.V, "custody") }

// Openers returns the manifest's openers, in manifest order.
func (m *Manifest) Openers() []Opener {
	a, ok := m.V.Get("openers")
	if !ok {
		return nil
	}
	var out []Opener
	for i := range a.Arr {
		o := &a.Arr[i]
		k, _ := ParseKey(str(o, "key"))
		lk, _ := ParseVkey(str(o, "log_vkey"), VkeyLog)
		out = append(out, Opener{ID: str(o, "id"), Key: k, Log: lk})
	}
	return out
}

// Opener returns the opener with this id, or nil.
func (m *Manifest) Opener(id string) *Opener {
	for _, o := range m.Openers() {
		if o.ID == id {
			return &o
		}
	}
	return nil
}

// Role returns a role, or an empty one when the manifest has none of that name.
func (m *Manifest) Role(name string) *Role {
	if r := m.Roles[name]; r != nil {
		return r
	}
	return &Role{}
}

// parseRoles reads every role of a payload that passed step 7.
func parseRoles(v *jcss.Value) map[string]*Role {
	out := map[string]*Role{}
	for _, r := range manifestRoles {
		m, ok := v.Get(r.name)
		if !ok {
			continue
		}
		out[r.name] = parseRole(m, r.name == "enrolment")
	}
	return out
}

// parseRole reads a role object that passed its member checks; uvDefault applies when it has no uv member.
func parseRole(m *jcss.Value, uvDefault bool) *Role {
	role := &Role{K: int(num(m, "k")), UV: uvDefault}
	if uv, ok := m.Get("uv"); ok {
		role.UV = uv.Bool
	}
	ks, _ := m.Get("keys")
	for _, kv := range ks.Arr {
		if k, err := ParseKey(kv.Str); err == nil {
			role.Keys = append(role.Keys, k)
		}
	}
	return role
}

// ParseManifest reads a stored manifest payload (state the node already accepted). It re-runs the member checks, so a
// corrupted store fails loudly instead of yielding an empty key set.
func ParseManifest(payload []byte) (*Manifest, error) {
	v, err := payloadSteps(payload, NSManifest, ManifestCap, manifestSchema())
	if err != nil {
		return nil, err
	}
	return &Manifest{Payload: payload, V: v, Fleet: str(v, "fleet"), Serial: uint64(num(v, "serial")), Prev: str(v, "prev"),
		Roles: parseRoles(v), Origin: str(v, "log_origin")}, nil
}

// FleetState is the verifier's own state for a fleet (section 1.4: key sets come from here, never from the object).
type FleetState struct {
	Fleet        string   // the pinned fleet id
	Genesis      string   // the pinned genesis digest
	Manifests    [][]byte // accepted manifest payloads, oldest first
	Now, Skew    int64
	Acceptances  []*Acceptance        // acceptances in force (from the bundle in force), for peer holders and certificates
	AcceptanceHW map[string]HighWater // per (fleet, peer): the highest acceptance serial applied, with its digest
	Bundle       BundleContext        // node state for bundle loads
	Node         NodeState            // node runtime state (auth)
	Topologies   [][]byte             // accepted topology payloads, oldest first
	Keystore     []ssh.PublicKey      // controller only: public halves of the private keys it holds (timereset_key_online)
}

// Stored returns the newest accepted manifest, or nil before genesis.
func (st *FleetState) Stored() (*Manifest, error) {
	if len(st.Manifests) == 0 {
		return nil, nil
	}
	return ParseManifest(st.Manifests[len(st.Manifests)-1])
}

// FleetID derives a fleet id from a genesis root set (section 2).
func FleetID(r *Role) string {
	blobs := make([][]byte, len(r.Keys))
	for i, k := range r.Keys {
		blobs[i] = k.Pub.Marshal()
	}
	sort.Slice(blobs, func(i, j int) bool { return bytes.Compare(blobs[i], blobs[j]) < 0 })
	str := func(out, b []byte) []byte { return append(binary.BigEndian.AppendUint32(out, uint32(len(b))), b...) }
	buf := str(nil, []byte("jumpcheck-fleet-v1"))
	buf = binary.BigEndian.AppendUint32(buf, uint32(r.K))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(r.Keys)))
	for _, b := range blobs {
		buf = str(buf, b)
	}
	s := sha256.Sum256(buf)
	return hex.EncodeToString(s[:16])
}

// uvFor returns the per-key user-verification rule of a role.
func uvFor(r *Role) func(ssh.PublicKey) bool {
	return func(k ssh.PublicKey) bool { raw, _ := sshsig.RawKey(k); return r.UV && r.Has(raw) }
}

// VerifyManifest checks a manifest envelope against the fleet state (section 4.1). On success the caller appends
// the payload to the state.
func VerifyManifest(st *FleetState, blob []byte) (*Manifest, error) {
	env, err := envelope.Parse(blob, ManifestCap) // steps 1 and 2
	if err != nil {
		return nil, err
	}
	stored, err := st.Stored()
	if err != nil {
		return nil, err
	}
	var cls *envelope.Classified
	if stored == nil { // step 3, genesis: the digest pin replaces the signatures
		if Digest(env.Payload) != st.Genesis {
			return nil, reason.New(reason.GenesisMismatch)
		}
	} else {
		root := stored.Role("root")
		if cls, err = envelope.Classify(env, NSManifest, root.PubKeys(), sigOpts(uvFor(root))); err != nil {
			return nil, err
		}
	}
	v, err := payloadSteps(env.Payload, NSManifest, ManifestCap, manifestSchema()) // steps 4 to 7 (members)
	if err != nil {
		return nil, err
	}
	m := &Manifest{Payload: env.Payload, V: v, Fleet: str(v, "fleet"), Serial: uint64(num(v, "serial")), Prev: str(v, "prev"),
		Roles: parseRoles(v), Origin: str(v, "log_origin")}
	if err := m.crossRules(); err != nil { // step 7, cross-member rules
		return nil, err
	}
	if m.Fleet != st.Fleet { // step 8
		return nil, reason.New(reason.WrongFleet)
	}
	if err := window(num(v, "issued"), num(v, "not_after"), st.Now, st.Skew, ManifestMaxWin); err != nil { // step 9
		return nil, err
	}
	if err := m.chain(stored); err != nil { // step 10
		return nil, err
	}
	// Step 11: bindings.
	own := m.Role("root")
	if stored == nil {
		if FleetID(own) != m.Fleet {
			return nil, reason.New(reason.FleetIDMismatch)
		}
	} else if countSigners(cls, stored.Role("root")) < stored.Role("root").K {
		return nil, reason.New(reason.SigThreshold)
	}
	ownCls, err := envelope.Classify(env, NSManifest, own.PubKeys(), sigOpts(uvFor(own)))
	if err != nil {
		if stored == nil {
			return nil, err // genesis: its own roots are the only key set there is
		}
		return nil, reason.New(reason.SigThreshold)
	}
	if countSigners(ownCls, own) < own.K {
		return nil, reason.New(reason.SigThreshold)
	}
	for _, k := range st.Keystore {
		if raw, ok := sshsig.RawKey(k); ok && m.Role("timereset").Has(raw) {
			return nil, reason.New(reason.TimeresetKeyOnline)
		}
	}
	return m, nil
}

func countSigners(c *envelope.Classified, r *Role) int {
	n := 0
	for _, s := range c.Signers {
		if r.Has(s) {
			n++
		}
	}
	return n
}

// crossRules is the cross-member part of step 7, in the order of the section 4.1 table; it also records the
// witness-quorum warning (section 11, OD-12).
func (m *Manifest) crossRules() error {
	if ak, _ := m.V.Get("audit_key"); len(b64(m.V, "audit_key")) != auditSizes[AuditKEMOf(m.V)].pub || ak == nil {
		return invalid()
	}
	w, _ := m.V.Get("witnesses")
	wk, _ := w.Get("keys")
	if k := num(w, "k"); k < 1 || k > int64(len(wk.Arr)) {
		return invalid()
	}
	// witness_parties declares every witness key exactly once, and nothing else.
	if wp, ok := m.V.Get("witness_parties"); ok {
		left := map[string]bool{}
		for _, k := range wk.Arr {
			left[k.Str] = true
		}
		for i := range wp.Arr {
			if k := str(&wp.Arr[i], "key"); !left[k] {
				return invalid()
			} else {
				delete(left, k)
			}
		}
		if len(left) != 0 {
			return invalid()
		}
	}
	// log_origin: <host name>/jumpcheck/<fleet id>, host of at least two labels and at most 128 characters.
	host, rest, ok := strings.Cut(m.Origin, "/jumpcheck/")
	if !ok || len(host) > 128 || !hostName(host, 2) || rest != m.Fleet {
		return invalid()
	}
	ctl, _ := ParseVkey(str(m.V, "ctl_log_vkey"), VkeyLog)
	if ctl.Name != m.Origin+"/ctl" {
		return invalid()
	}
	// Openers (ADR-0019 OP5): present unless keyless, ids unique, each log key named under log_origin.
	_, hasOpeners := m.V.Get("openers")
	switch {
	case m.Custody() == CustodyKeyless && hasOpeners:
		return invalid()
	case m.Custody() != CustodyKeyless && !hasOpeners:
		return reason.New(reason.FieldMissing)
	}
	rids := map[string]bool{}
	for _, ra := range m.ReadApprovers() {
		if rids[ra.ID] {
			return invalid()
		}
		rids[ra.ID] = true
	}
	ids := map[string]bool{}
	for _, o := range m.Openers() {
		if ids[o.ID] || o.Log.Name != m.Origin+"/"+o.ID {
			return invalid()
		}
		ids[o.ID] = true
	}
	// One key in two slots, by raw key (SF-31, D14).
	seen := map[string]bool{}
	for _, raw := range m.SlotRaws() {
		if seen[string(raw)] {
			return invalid()
		}
		seen[string(raw)] = true
	}
	if k := num(w, "k"); 2*k <= int64(len(wk.Arr)) {
		m.Warnings = append(m.Warnings, WarnQuorumBelowM)
	}
	return nil
}

// SlotKeys returns the SSH keys of every manifest key slot: the roles, the issuer CAs, the approver keys, the
// KeyClerk keys and the opener keys (section 4.1, SF-31).
func (m *Manifest) SlotKeys() []*Key {
	var out []*Key
	for _, r := range manifestRoles {
		out = append(out, m.Role(r.name).Keys...)
	}
	for _, list := range []struct{ arr, member string }{{"issuers", "ca"}, {"approvers", "key"}, {"read_approvers", "key"}} {
		a, ok := m.V.Get(list.arr)
		if !ok { // read_approvers is optional
			continue
		}
		for i := range a.Arr {
			if s := str(&a.Arr[i], list.member); s != "" {
				if k, _ := ParseKey(s); k != nil {
					out = append(out, k)
				}
			}
		}
	}
	if kc, ok := m.V.Get("keyclerk"); ok {
		for _, n := range []string{"broker_keys", "records_keys"} {
			ks, _ := kc.Get(n)
			for _, kv := range ks.Arr {
				if k, _ := ParseKey(kv.Str); k != nil {
					out = append(out, k)
				}
			}
		}
	}
	for _, o := range m.Openers() {
		if o.Key != nil {
			out = append(out, o.Key)
		}
	}
	return out
}

// SlotRaws returns the raw 32-byte keys of every slot, the SSH keys first, then the witness keys, the ctl log key and
// the opener log keys.
func (m *Manifest) SlotRaws() [][]byte {
	var out [][]byte
	for _, k := range m.SlotKeys() {
		out = append(out, k.Raw)
	}
	w, _ := m.V.Get("witnesses")
	wk, _ := w.Get("keys")
	for _, kv := range wk.Arr {
		if vk, _ := ParseWitnessVkey(kv.Str); vk != nil {
			out = append(out, vk.Raw)
		}
	}
	if ctl, _ := ParseVkey(str(m.V, "ctl_log_vkey"), VkeyLog); ctl != nil {
		out = append(out, ctl.Raw)
	}
	for _, o := range m.Openers() {
		if o.Log != nil {
			out = append(out, o.Log.Raw)
		}
	}
	return out
}

// chain is step 10 (section 4.1 table): rollback, conflict, then the chain itself.
func (m *Manifest) chain(stored *Manifest) error {
	if stored == nil {
		return chain(m.Serial, m.Prev, m.Payload, 0, nil)
	}
	if err := chain(m.Serial, m.Prev, m.Payload, stored.Serial, stored.Payload); err != nil {
		return err
	}
	if m.Serial == stored.Serial+1 && m.Origin != stored.Origin {
		return reason.New(reason.ManifestChain) // log_origin is fixed at genesis
	}
	return nil
}

// chain is the serial chain of an object stream (manifest, topology): rollback, conflict, then serial + 1 with prev
// the digest of the stored payload; the first object of a stream has serial 1 and no prev.
func chain(serial uint64, prev string, payload []byte, storedSerial uint64, stored []byte) error {
	if stored == nil {
		if serial != 1 || prev != "" {
			return reason.New(reason.ManifestChain)
		}
		return nil
	}
	switch {
	case serial < storedSerial:
		return reason.New(reason.SerialRollback)
	case serial == storedSerial && !bytes.Equal(payload, stored):
		return reason.New(reason.SerialConflict)
	case serial == storedSerial:
		return nil // the same object again
	case serial != storedSerial+1 || prev != Digest(stored):
		return reason.New(reason.ManifestChain)
	}
	return nil
}

func sigOpts(uv func(ssh.PublicKey) bool) sshsig.Options { return sshsig.Options{UVRequired: uv} }
