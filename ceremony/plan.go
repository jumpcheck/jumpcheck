// Package ceremony holds the ceremony toolset: the fleet plan and its checks,
// key collection, the manifest and topology payloads, signature collection, the node file and the ceremony record.
// It never holds a root, topology, enrolment, time-reset or maintainer private key: people sign with ssh-keygen and
// the tools check what they bring, with the verifier the node runs (formats/objects).
package ceremony

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// Person is one key holder.
type Person struct {
	ID     string `json:"id"`     // file name of the key, unique within its slot kind
	Name   string `json:"name"`   // the person, as people say it
	Party  string `json:"party"`  // the organisation the person works for
	Device string `json:"device"` // hardware or software
	Place  string `json:"place,omitempty"`
}

// RolePlan is a manifest role: its threshold and holders.
type RolePlan struct {
	K       int      `json:"k"`
	UV      *bool    `json:"uv,omitempty"`
	Holders []Person `json:"holders"`
}

// IssuerPlan is one issuer CA.
type IssuerPlan struct {
	ID     string `json:"id"`
	Holder Person `json:"holder"`
}

// ApproverPlan is one approver (type fido or agent).
type ApproverPlan struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Subject string `json:"subject"`
	UV      bool   `json:"uv"`
	Holder  Person `json:"holder"`
}

// OpenerPlan is one opener instance and the people who administer its host.
type OpenerPlan struct {
	ID     string `json:"id"`
	Host   string `json:"host"`
	Admins string `json:"admins"`
}

// WitnessPlan is one witness: who runs it, on which host, administered by whom, and whether the fleet root declares
// it independent of the fleet's owner (the ceremony design, section 3.3).
type WitnessPlan struct {
	ID          string `json:"id"`
	Name        string `json:"name"` // the witness's signed-note key name, a host name
	Party       string `json:"party"`
	Host        string `json:"host"`
	Admins      string `json:"admins"`
	Independent bool   `json:"independent"`
}

// NodePlan is one node and its group.
type NodePlan struct {
	ID    string `json:"id"`
	Group string `json:"group"`
	Site  string `json:"site"`
}

// Plan is plan.json: every manifest slot with its holder, and the fleet-wide choices that are expensive to change.
type Plan struct {
	Label          string               `json:"label"`
	Profile        string               `json:"profile"`
	Customer       string               `json:"customer"`
	LogHost        string               `json:"log_host"`
	ControllerHost string               `json:"controller_host"`
	ManifestDays   int                  `json:"manifest_days"`
	TopologyDays   int                  `json:"topology_days"`
	Custody        string               `json:"custody"`
	CheckpointS    int                  `json:"checkpoint_interval_s"`
	StandingS      int                  `json:"standing_after_s"`
	Trust          string               `json:"trust"`
	Island         bool                 `json:"island"`
	Roles          map[string]*RolePlan `json:"roles"`
	Issuers        []IssuerPlan         `json:"issuers"`
	Approvers      []ApproverPlan       `json:"approvers"`
	Openers        []OpenerPlan         `json:"openers"`
	Witnesses      []WitnessPlan        `json:"witnesses"`
	WitnessK       int                  `json:"witness_k"`
	Nodes          []NodePlan           `json:"nodes"`
}

// roleLimits are the format limits of section 4.1 per role: holders and the highest k (0 means "the number of keys").
var roleLimits = []struct {
	name     string
	req      bool
	maxKeys  int
	kMax     int
	hardware bool
	what     string
}{
	{"root", true, 5, 0, true, "changes who holds every other key (about once a year)"},
	{"bundle", true, 8, 1, false, "signs each node's policy; lives on the signer host"},
	{"federation", true, 8, 1, true, "admits a partner fleet's people"},
	{"release", true, 8, 1, false, "the vendor's release key: copy the one shipped with the package, do not make one"},
	{"topology", true, 5, 0, true, "adds and removes nodes"},
	{"enrolment", true, 5, 0, true, "enrols people's keys"},
	{"timereset", true, 4, 2, true, "repairs a node clock that jumped; never on the controller"},
	{"maintainer", true, 8, 2, true, "approves policy changes (the customer's owner and a deputy)"},
	{"host_ca", false, 8, 1, true, "signs target host keys"},
}

// uvRoles are the roles whose keys must also prove the holder (PIN or biometric), not only presence, unless the plan
// turns it off explicitly ("uv": false), which check warns about and the record shows (red team CT-14).
var uvRoles = map[string]bool{"root": true, "topology": true, "enrolment": true, "timereset": true, "maintainer": true}

// RoleUV is the user-verification rule of a role in this plan.
func RoleUV(name string, r *RolePlan) bool {
	if r != nil && r.UV != nil {
		return *r.UV
	}
	return uvRoles[name]
}

var reID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$`)

var reserved = map[string]bool{"ctl": true, "client": true, "target": true, "entry": true, "peer": true, "node": true}

// LoadPlan reads dir/plan.json.
func LoadPlan(dir string) (*Plan, error) {
	b, err := readCapped(filepath.Join(dir, "plan.json"))
	if err != nil {
		return nil, fmt.Errorf("no plan in %s: run `jumpcheck-ceremony plan` first (%w)", dir, err)
	}
	var p Plan
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("plan.json: %w", err)
	}
	if probs := textProblems(&p, true); len(probs) > 0 {
		return nil, fmt.Errorf("plan.json: %s", strings.Join(probs, "; "))
	}
	return &p, nil
}

// SavePlan writes dir/plan.json.
func SavePlan(dir string, p *Plan) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "plan.json"), append(b, '\n'))
}

func yes() *bool { b := true; return &b }

// NewPlan returns the starting plan of a profile: customer (one site), customer-sites (several sites) or vendor.
// Names are left empty: `check` lists what must be filled in.
func NewPlan(profile, label, customer, logHost string) (*Plan, error) {
	hw := func(id string) Person { return Person{ID: id, Party: customer, Device: "hardware"} }
	sw := func(id string) Person { return Person{ID: id, Party: customer, Device: "software"} }
	p := &Plan{Label: label, Profile: profile, Customer: customer, LogHost: logHost, ManifestDays: 365,
		TopologyDays: 365, Custody: "opener", CheckpointS: 3600, StandingS: 86400, WitnessK: 1,
		Roles: map[string]*RolePlan{
			"root":       {K: 2, UV: yes(), Holders: []Person{hw("root-1"), hw("root-2"), hw("root-3")}},
			"bundle":     {K: 1, Holders: []Person{sw("signer")}},
			"federation": {K: 1, UV: yes(), Holders: []Person{hw("federation-1")}},
			"release": {K: 1, Holders: []Person{{ID: "vendor", Name: "Jumpcheck release key", Party: "vendor",
				Device: "software"}}},
			"topology":   {K: 1, UV: yes(), Holders: []Person{hw("topology-1"), hw("topology-2")}},
			"enrolment":  {K: 2, Holders: []Person{hw("enrol-1"), hw("enrol-2")}},
			"timereset":  {K: 1, UV: yes(), Holders: []Person{hw("timereset-1")}},
			"maintainer": {K: 1, UV: yes(), Holders: []Person{hw("owner"), hw("deputy")}},
		},
		Issuers:   []IssuerPlan{{ID: "issuer", Holder: sw("issuer")}},
		Approvers: []ApproverPlan{{ID: "approver-1", Type: "fido", UV: true, Holder: hw("approver-1")}},
		Openers:   []OpenerPlan{{ID: "opn"}},
		Witnesses: []WitnessPlan{{ID: "witness-1", Party: customer}},
		Nodes:     []NodePlan{{ID: "edge-1", Group: "edge"}},
	}
	switch profile {
	case "customer":
	case "customer-sites":
		p.Approvers = append(p.Approvers, ApproverPlan{ID: "approver-2", Type: "fido", UV: true, Holder: hw("approver-2")})
		p.Nodes = append(p.Nodes, NodePlan{ID: "edge-2", Group: "edge"}, NodePlan{ID: "site-1", Group: "site"})
	case "vendor":
		p.Trust = "internal"
	default:
		return nil, fmt.Errorf("profile %q: use customer, customer-sites or vendor", profile)
	}
	return p, nil
}

// Finding is one result of Check: refuse (the plan cannot go to a ceremony), warn, or ask (a question that is
// expensive to answer later).
type Finding struct {
	Level string
	Text  string
}

// Check runs the plan checks of the ceremony design (sections 2 and 3.3) and returns the findings in plan order.
func Check(p *Plan) []Finding {
	var out []Finding
	refuse := func(f string, a ...any) { out = append(out, Finding{"refuse", fmt.Sprintf(f, a...)}) }
	warn := func(f string, a ...any) { out = append(out, Finding{"warn", fmt.Sprintf(f, a...)}) }
	ask := func(f string, a ...any) { out = append(out, Finding{"ask", fmt.Sprintf(f, a...)}) }

	if p.Label == "" || p.Customer == "" {
		refuse("Give the fleet a label and name the customer (label, customer).")
	}
	if !hostName(p.LogHost) {
		refuse("log_host %q is not a host name with at least two labels: the log origin is <log_host>/jumpcheck/"+
			"<fleet id>, fixed for the fleet's life.", p.LogHost)
	} else {
		ask("The log origin will be %s/jumpcheck/<fleet id> and can never change. Check that %s belongs to %s, "+
			"not to the MSP.", p.LogHost, registrable(p.LogHost), p.Customer)
	}
	if p.ManifestDays < 1 || p.ManifestDays > 400 || p.TopologyDays < 1 || p.TopologyDays > 400 {
		refuse("manifest_days and topology_days are 1 to 400.")
	}
	if p.CheckpointS < 60 || p.CheckpointS > 86400 || p.StandingS < 3600 || p.StandingS > 2592000 {
		refuse("checkpoint_interval_s is 60 to 86400 and standing_after_s 3600 to 2592000.")
	}

	who := func(x Person) string {
		return strings.ToLower(strings.TrimSpace(x.Name)) + "|" + strings.ToLower(x.Party)
	}
	for _, lim := range roleLimits {
		r := p.Roles[lim.name]
		if r == nil {
			if lim.req {
				refuse("Role %s is missing: it %s.", lim.name, lim.what)
			}
			continue
		}
		n := len(r.Holders)
		kMax := lim.kMax
		if kMax == 0 || kMax > n {
			kMax = n
		}
		if n < 1 || n > lim.maxKeys {
			refuse("Role %s needs 1 to %d key holders, not %d.", lim.name, lim.maxKeys, n)
		}
		if r.K < 1 || r.K > kMax {
			refuse("Role %s: k is %d; it must be 1 to %d.", lim.name, r.K, kMax)
		}
		ids := map[string]bool{}
		for _, h := range r.Holders {
			checkPerson(h, "role "+lim.name, ids, refuse)
			if lim.hardware && h.Device != "hardware" {
				refuse("%s's %s key must be on a hardware key: it %s.", nameOr(h), lim.name, lim.what)
			}
			if lim.name == "bundle" && h.Device == "hardware" {
				warn("The bundle key is on a hardware key: every bundle then needs a touch. v1 uses a software key " +
					"on the signer host, encrypted at rest (C-D5).")
			}
		}
	}
	if r := p.Roles["root"]; r != nil && r.K == 1 {
		warn("Root threshold is 1: one person alone can change who controls access. Two of three is the default.")
	}
	for name, r := range p.Roles {
		if uvRoles[name] && r != nil && r.UV != nil && !*r.UV {
			warn("%s keys are set to presence only (\"uv\": false): a stolen key needs no PIN. The record shows it.",
				roleTitle(name))
		}
	}
	// Principle 4: one person who alone can enrol a key and alone approve a policy can let in anyone (CT-14).
	for _, x := range alone(p.Roles["enrolment"], who) {
		for _, y := range alone(p.Roles["maintainer"], who) {
			if x == y {
				refuse("%s alone can both enrol people (enrolment) and approve policy changes (maintainer). Give "+
					"one of the two to someone else, or raise its threshold.", display(x))
			}
		}
	}
	if alone := soleQuorum(p.Roles["topology"], who); alone != "" && alone == soleQuorum(p.Roles["enrolment"], who) {
		refuse("%s alone can both add nodes (topology) and enrol people (enrolment). Give one of the two to "+
			"someone else.", display(alone))
	}
	if m := p.Roles["maintainer"]; m != nil {
		for _, h := range m.Holders {
			if !strings.EqualFold(h.Party, p.Customer) {
				refuse("Maintainer %s works for %s, not for %s: the maintainer approves policy changes, so the "+
					"customer would no longer decide its own policy.", nameOr(h), h.Party, p.Customer)
			}
		}
		// PA-14: k = n means one lost or absent key stops every policy change; one person with two keys is one
		// person, whatever k says.
		if len(m.Holders) > 0 && m.K >= len(m.Holders) {
			refuse("Maintainer: %d of %d keys must sign, so one lost key or one absent person stops every policy "+
				"change. Add a deputy, or lower k.", m.K, len(m.Holders))
		}
		seen := map[string]bool{}
		for _, h := range m.Holders {
			if w := who(h); strings.TrimSpace(h.Name) != "" && seen[w] {
				refuse("Maintainer: %s holds two maintainer keys. The deputy must be another person.", display(w))
			} else {
				seen[w] = true
			}
		}
	}

	ids := map[string]bool{}
	for _, is := range p.Issuers {
		checkID(is.ID, "issuer", ids, refuse)
		checkPerson(is.Holder, "issuer "+is.ID, map[string]bool{}, refuse)
	}
	if len(p.Issuers) < 1 || len(p.Issuers) > 8 {
		refuse("Name 1 to 8 issuers.")
	}
	ids = map[string]bool{}
	for _, a := range p.Approvers {
		checkID(a.ID, "approver", ids, refuse)
		switch a.Type {
		case "fido":
			if !rePrincipal.MatchString(a.Subject) {
				refuse("Approver %s: subject %q is not a principal (the person's login name).", a.ID, a.Subject)
			}
			if a.Holder.Device != "hardware" {
				refuse("Approver %s approves on a hardware key; device must be hardware.", a.ID)
			}
		case "agent":
			if !strings.HasPrefix(a.Subject, "node:") {
				refuse("Approver %s is an agent: its subject is node:<node id>.", a.ID)
			}
		default:
			refuse("Approver %s: type %q; the ceremony tools make fido and agent approvers.", a.ID, a.Type)
		}
		checkPerson(a.Holder, "approver "+a.ID, map[string]bool{}, refuse)
	}
	if len(p.Approvers) < 1 || len(p.Approvers) > 64 {
		refuse("Name 1 to 64 approvers.")
	} else if len(p.Approvers) < 2 {
		warn("One approver: when that person is away, nobody can approve access.")
	}
	ask("Approvers can only be added at a root ceremony. List everyone who may approve in the coming year now, " +
		"deputies and night shift included.")

	switch p.Custody {
	case "opener", "single_party":
		if len(p.Openers) < 1 || len(p.Openers) > 4 {
			refuse("Custody %s needs 1 to 4 openers.", p.Custody)
		}
		ids = map[string]bool{}
		for _, o := range p.Openers {
			if (o.ID != "opn" && !strings.HasPrefix(o.ID, "opn-")) || (o.ID != "opn" && !reID.MatchString(o.ID)) {
				refuse("Opener id %q: it is opn or starts with opn-.", o.ID)
			}
			if ids[o.ID] {
				refuse("Opener id %s is used twice.", o.ID)
			}
			ids[o.ID] = true
			if o.Host == "" || o.Admins == "" {
				refuse("Opener %s: name its host and who administers that host. Whoever administers it can read "+
					"sealed details, whatever the plan says about custody.", o.ID)
			}
		}
		if p.Custody == "single_party" {
			warn("Custody single_party: the operator can read sealed details. Every tool and the auditor page " +
				"will say so.")
		}
	case "keyless":
		if len(p.Openers) > 0 {
			refuse("Custody keyless has no openers; remove them.")
		}
		warn("Custody keyless: nobody can read sealed details later, an auditor included.")
	default:
		refuse("custody is opener, single_party or keyless.")
	}

	checkWitnesses(p, refuse, warn, ask)

	if p.Island {
		warn("Island mode needs the site_approvers role of SPEC draft 7. Adding a role later is a root ceremony: " +
			"plan it with draft 7.")
	} else {
		ask("Must a site keep working when the link to HQ is down? If so set island: true now; adding it later is " +
			"a root ceremony.")
	}

	if len(p.Nodes) < 1 {
		refuse("Name at least one node.")
	}
	ids = map[string]bool{}
	for _, n := range p.Nodes {
		checkID(n.ID, "node", ids, refuse)
		if !reID.MatchString(n.Group) || reserved[n.Group] {
			refuse("Node %s: group %q is not a valid group id.", n.ID, n.Group)
		}
	}
	return out
}

func checkWitnesses(p *Plan, refuse, warn, ask func(string, ...any)) {
	n := len(p.Witnesses)
	if n < 1 || n > 8 {
		refuse("Name 1 to 8 witnesses.")
		return
	}
	if p.WitnessK < 1 || p.WitnessK > n {
		refuse("witness_k is %d; it must be 1 to %d.", p.WitnessK, n)
	} else if n > 1 && 2*p.WitnessK <= n {
		warn("%d of %d witnesses co-sign: fewer than a majority, so two groups of witnesses could each sign "+
			"another history (quorum_below_majority).", p.WitnessK, n)
	}
	admins, ids := map[string]string{}, map[string]bool{}
	internal := 0
	for _, w := range p.Witnesses {
		checkID(w.ID, "witness", ids, refuse)
		if !hostName(w.Name) {
			refuse("Witness %s: its key name %q must be a host name.", w.ID, w.Name)
		}
		if w.Host == "" || w.Admins == "" || w.Party == "" {
			refuse("Witness %s: name who runs it (party), its host and who administers that host.", w.ID)
			continue
		}
		if !objects.PartyLabel(w.Party) {
			refuse("Witness %s: party %q is not a plain organisation name (up to 64 letters, digits, spaces and "+
				". , & ' ( ) / -; starting with a letter or digit).", w.ID, w.Party)
		}
		if strings.EqualFold(w.Host, p.ControllerHost) {
			refuse("Witness %s runs on the controller host %s: it would witness its own log.", w.ID, w.Host)
		}
		a := strings.ToLower(strings.TrimSpace(w.Admins))
		if prev, ok := admins[a]; ok {
			refuse("Witnesses %s and %s are administered by the same people (%s): that is one witness with two "+
				"keys. Put them on hosts with different administrators.", prev, w.ID, w.Admins)
		}
		admins[a] = w.ID
		if !w.Independent {
			internal++
		}
	}
	switch p.Trust {
	case "internal":
		ask("Trust is internal: the witnesses guard against one insider but convince nobody outside %s. Vendors "+
			"and auditors will see them declared internal.", p.Customer)
	case "outside":
		if internal >= p.WitnessK {
			refuse("Vendors and auditors must be able to trust this log, but %d internal witnesses can co-sign "+
				"without any independent one. Add an independent witness (the MSP, the vendor, the auditor or a "+
				"public witness) or lower the internal count below witness_k.", internal)
		}
	default:
		ask("Who must be able to trust this log: only your own people (trust: internal), or also your vendors and " +
			"auditors (trust: outside)?")
	}
}

var rePrincipal = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func checkID(id, kind string, seen map[string]bool, refuse func(string, ...any)) {
	if !reID.MatchString(id) || reserved[id] || id == "opn" || strings.HasPrefix(id, "opn-") {
		refuse("%s id %q: lower case letters, digits and hyphens, 2 to 32 characters, not a reserved word.", kind, id)
	}
	if seen[id] {
		refuse("%s id %s is used twice.", kind, id)
	}
	seen[id] = true
}

func checkPerson(h Person, where string, seen map[string]bool, refuse func(string, ...any)) {
	checkID(h.ID, where+" holder", seen, refuse)
	if strings.TrimSpace(h.Name) == "" || strings.TrimSpace(h.Party) == "" {
		refuse("%s: holder %s needs a name and the organisation they work for.", where, h.ID)
	}
	if h.Device != "hardware" && h.Device != "software" {
		refuse("%s: holder %s: device is hardware or software.", where, h.ID)
	}
}

// alone returns every person who alone holds k keys of the role, sorted.
func alone(r *RolePlan, who func(Person) string) []string {
	if r == nil {
		return nil
	}
	count := map[string]int{}
	for _, h := range r.Holders {
		count[who(h)]++
	}
	var out []string
	for k, n := range count {
		if n >= r.K && k != "|" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// soleQuorum returns the one person who alone holds k keys of the role, or "".
func soleQuorum(r *RolePlan, who func(Person) string) string {
	if r == nil {
		return ""
	}
	count := map[string]int{}
	for _, h := range r.Holders {
		count[who(h)]++
	}
	keys := make([]string, 0, len(count))
	for k := range count {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if count[k] >= r.K && k != "|" {
			return k
		}
	}
	return ""
}

func display(who string) string { n, p, _ := strings.Cut(who, "|"); return withParty(n, p) }

func nameOr(h Person) string {
	if h.Name != "" {
		return h.Name
	}
	return h.ID
}

func hostName(s string) bool {
	if len(s) > 128 || s != strings.ToLower(s) {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !reLabel.MatchString(l) {
			return false
		}
	}
	return true
}

var reLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func registrable(h string) string {
	l := strings.Split(h, ".")
	if len(l) <= 2 {
		return h
	}
	return strings.Join(l[len(l)-2:], ".")
}
