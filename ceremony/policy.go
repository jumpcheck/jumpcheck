package ceremony

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jumpcheck/jumpcheck/data"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	toml "github.com/pelletier/go-toml/v2"
)

// The policy source (ceremony design section 4, C-D3): TOML files under <fleet dir>/policy/, read together. People write
// titles and labels; the compiler turns them into one policy per node.

// Settings are the fleet-wide policy choices.
type Settings struct {
	MinVersion      string   `toml:"min_version"`
	BundleDays      int      `toml:"bundle_days"`
	WarnDays        int      `toml:"warn_days"`
	OnStale         string   `toml:"on_stale"`
	OnUnsynced      string   `toml:"on_unsynced"`
	OnAuditFull     string   `toml:"on_audit_full"`
	KexMin          string   `toml:"kex_min"`
	PredAuth        string   `toml:"pred_auth"`
	SkewS           int      `toml:"skew_s"`
	PathMax         int      `toml:"path_max"`
	CertTTLMaxHours int      `toml:"cert_ttl_max_hours"`
	TicketTTLMaxHrs int      `toml:"ticket_ttl_max_hours"`
	ChannelsMax     int      `toml:"channels_max"`
	ConnsPerPredMax int      `toml:"conns_per_pred_max"`
	Approvers       []string `toml:"approvers"`
	BreakGlassHours int      `toml:"break_glass_hours"`
	BreakGlassFront bool     `toml:"break_glass_via_front"`
	BreakGlassFrom  []string `toml:"break_glass_sources"` // prefixes; empty = any source (draft 7, R15)
}

// NodeSource narrows what one node listens on.
type NodeSource struct {
	Listen []string `toml:"listen"`
}

// Target is a labelled target: what people call it and where it is.
type Target struct {
	Title   string `toml:"title"`
	Address string `toml:"address"`
	Kind    string `toml:"kind"`
	Group   string `toml:"group"`
	Account string `toml:"account"`
	Name    string `toml:"name"`
	DNSSEC  string `toml:"dnssec"`
	// NLATLS is the owner's declaration that an rdp target requires Network Level Authentication over TLS (K1).
	NLATLS bool `toml:"nla_tls"`
}

// PersonSource is one person a rule names.
type PersonSource struct {
	Name      string `toml:"name"`
	Org       string `toml:"org"`
	Principal string `toml:"principal"`
}

// RuleSource is one rule as people write it.
type RuleSource struct {
	Title         string   `toml:"title"`
	Who           string   `toml:"who"`
	Target        string   `toml:"target"`
	Scope         string   `toml:"scope"`
	ViewEnforced  string   `toml:"view_enforced"`
	Approvals     int      `toml:"approvals"`
	ApprovalTypes []string `toml:"approval_types"`
	MaxHours      int      `toml:"max_hours"`
	Path          []string `toml:"path"`
	BreakGlass    bool     `toml:"break_glass"`
}

// DenySource is one deny entry with the reason in words.
type DenySource struct {
	What   string `toml:"what"`
	Cert   string `toml:"cert_ca"`
	Serial int64  `toml:"cert_serial"`
	Key    string `toml:"key"`
	Ticket string `toml:"ticket"`
	Until  string `toml:"until"`
}

type sourceFile struct {
	Settings *Settings               `toml:"settings"`
	Nodes    map[string]NodeSource   `toml:"nodes"`
	Targets  map[string]Target       `toml:"targets"`
	People   map[string]PersonSource `toml:"people"`
	Rules    map[string]RuleSource   `toml:"rules"`
	Deny     []DenySource            `toml:"deny"`
}

// Source is the whole policy source.
type Source struct {
	Settings Settings
	Nodes    map[string]NodeSource
	Targets  map[string]Target
	People   map[string]PersonSource
	Rules    map[string]RuleSource
	Deny     []DenySource
	Digest   string // over the files, in name order: what the maintainer approved
}

// LoadSource reads every .toml file under dir/policy, in name order; an id defined in two files is refused.
func LoadSource(dir string) (*Source, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "policy", "*.toml"))
	if len(files) == 0 {
		return nil, fmt.Errorf("no policy source: write %s (see `jumpcheck-ceremony compile -example`)",
			filepath.Join(dir, "policy", "fleet.toml"))
	}
	sort.Strings(files)
	src := &Source{Nodes: map[string]NodeSource{}, Targets: map[string]Target{}, People: map[string]PersonSource{},
		Rules: map[string]RuleSource{}}
	var all bytes.Buffer
	settingsIn := ""
	for _, f := range files {
		b, err := readCapped(f)
		if err != nil {
			return nil, err
		}
		// The digest covers a length-prefixed list of (file name, sha256 of its bytes): no two source sets share
		// one (red team CT-10).
		sum := sha256.Sum256(b)
		fmt.Fprintf(&all, "%d:%s %x\n", len(filepath.Base(f)), filepath.Base(f), sum)
		var sf sourceFile
		dec := toml.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sf); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		if sf.Settings != nil {
			if settingsIn != "" {
				return nil, fmt.Errorf("[settings] is in both %s and %s", settingsIn, filepath.Base(f))
			}
			settingsIn, src.Settings = filepath.Base(f), *sf.Settings
		}
		dup := func(kind, id string) error {
			return fmt.Errorf("%s: %s %s is defined in another file too", filepath.Base(f), kind, id)
		}
		for id, v := range sf.Nodes {
			if _, ok := src.Nodes[id]; ok {
				return nil, dup("node", id)
			}
			src.Nodes[id] = v
		}
		for id, v := range sf.Targets {
			if _, ok := src.Targets[id]; ok {
				return nil, dup("target", id)
			}
			src.Targets[id] = v
		}
		for id, v := range sf.People {
			if _, ok := src.People[id]; ok {
				return nil, dup("person", id)
			}
			src.People[id] = v
		}
		for id, v := range sf.Rules {
			if _, ok := src.Rules[id]; ok {
				return nil, dup("rule", id)
			}
			src.Rules[id] = v
		}
		src.Deny = append(src.Deny, sf.Deny...)
	}
	if settingsIn == "" {
		return nil, fmt.Errorf("no [settings] in the policy source")
	}
	src.Digest = objects.Digest(all.Bytes())
	if probs := textProblems(src, false); len(probs) > 0 {
		sort.Strings(probs)
		return nil, fmt.Errorf("policy source: %s", strings.Join(probs, "; "))
	}
	return src, nil
}

var kinds = map[string]bool{"ssh": true, "rdp": true, "winps": true, "netconf": true, "gnmi": true, "https": true,
	"k8s": true, "db": true, "vnc": true, "spice": true, "modbus": true}

type refusal struct {
	Rule  string `toml:"rule"`
	What  string `toml:"what"`
	Why   string `toml:"why"`
	Ports []int  `toml:"ports"`
}

// The refusals the compiler applies by something other than a port; data/refuse-list.toml words them.
const (
	ruleUDP = "udp"
	ruleRDP = "rdp_without_nla_tls"
)

// refusedPorts reads the refuse list: by port, and by rule name under the negative keys -1 (udp) and -2 (rdp).
func refusedPorts() (map[int]refusal, error) {
	var f struct {
		Refuse []refusal `toml:"refuse"`
	}
	if err := toml.Unmarshal(data.RefuseList, &f); err != nil {
		return nil, fmt.Errorf("refuse list: %w", err)
	}
	out := map[int]refusal{}
	for _, r := range f.Refuse {
		for _, p := range r.Ports {
			out[p] = r
		}
		switch r.Rule {
		case ruleUDP:
			out[-1] = r
		case ruleRDP:
			out[-2] = r
		}
	}
	if out[-1].What == "" || out[-2].What == "" {
		return nil, fmt.Errorf("refuse list: the %s and %s entries are missing", ruleUDP, ruleRDP)
	}
	return out, nil
}

// Compiled is the compiler's result.
type Compiled struct {
	Policies map[string][]byte // node id -> policy bytes (JCS-S)
	Preview  string
	Warnings []string
	Index    map[string]map[string]string // node id -> rule id -> title: the labels the preview annotates
}

// Compile turns the policy source into one policy per node of the newest verified topology, deterministically: the
// same source and the same verified chains give the same bytes. Every policy is checked with the node's policy rules
// (objects.CheckPolicy). Problems a person must fix are returned as one error listing all of them.
func Compile(dir string, p *Plan, src *Source) (*Compiled, error) {
	st, err := Collect(dir, p)
	if err != nil {
		return nil, err
	}
	for _, h := range st.Heads {
		if !h.Done {
			return nil, fmt.Errorf("%s %d is not finished (%s)", ChainKind(h.Chain), h.Serial, h.Waiting)
		}
	}
	man, _ := st.State.Stored()
	topo, err := st.State.StoredTopology()
	if err != nil || topo == nil {
		return nil, fmt.Errorf("no verified topology yet: run the topology ceremony first")
	}
	refused, err := refusedPorts()
	if err != nil {
		return nil, err
	}
	var problems, warnings []string
	bad := func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }
	warn := func(f string, a ...any) { warnings = append(warnings, fmt.Sprintf(f, a...)) }
	s := src.Settings
	if _, ok := objects.ParseVersion(s.MinVersion); !ok {
		bad("settings.min_version %q is not <major>.<minor>.<patch>", s.MinVersion)
	}
	if s.BundleDays < 1 || s.BundleDays > 30 || s.WarnDays < 1 || s.WarnDays >= s.BundleDays {
		bad("settings: bundle_days is 1 to 30 and warn_days is 1 to bundle_days - 1")
	}
	for name, v := range map[string][2]string{"on_stale": {s.OnStale, "serve refuse"},
		"on_unsynced": {s.OnUnsynced, "serve refuse"}, "on_audit_full": {s.OnAuditFull, "close keep"}} {
		if !inSet(strings.Fields(v[1]), v[0]) {
			bad("settings.%s is one of: %s", name, v[1])
		}
	}
	if s.KexMin != "" && s.KexMin != "classical" && s.KexMin != "pq_hybrid" {
		bad("settings.kex_min is classical or pq_hybrid")
	}
	if len(s.BreakGlassFrom) > 8 {
		bad("settings.break_glass_sources has at most 8 prefixes")
	}
	for _, x := range s.BreakGlassFrom {
		if _, ok := objects.ParsePrefix(x); !ok {
			bad("settings.break_glass_sources: %q is not a prefix such as 10.30.0.0/24 or [fd00:30::]/64 "+
				"(host bits zero; IPv4 /8 to /32, IPv6 /32 to /128)", x)
		}
	}
	if s.PredAuth != "address" && s.PredAuth != "key" {
		bad("settings.pred_auth is required (draft 7): key, so each hop proves itself with a signed statement, " +
			"or address, so a hop is known by its egress address only")
	}
	if s.SkewS < 0 || s.SkewS > 300 || s.PathMax < 1 || s.PathMax > 8 || s.CertTTLMaxHours < 1 ||
		s.CertTTLMaxHours > 24 || s.TicketTTLMaxHrs < 1 || s.TicketTTLMaxHrs > 720 || s.ChannelsMax < 1 ||
		s.ChannelsMax > 64 || s.ConnsPerPredMax < 1 || s.ConnsPerPredMax > 4096 || s.BreakGlassHours < 0 ||
		s.BreakGlassHours > 168 {
		bad("settings: skew_s 0-300, path_max 1-8, cert_ttl_max_hours 1-24, ticket_ttl_max_hours 1-720, " +
			"channels_max 1-64, conns_per_pred_max 1-4096, break_glass_hours 0-168")
	}

	// Approvers: the source's list or every manifest approver.
	manApprovers := map[string]string{} // id -> type
	apps, _ := man.V.Get("approvers")
	for i := range apps.Arr {
		a := &apps.Arr[i]
		id, _ := a.Get("id")
		ty, _ := a.Get("type")
		manApprovers[id.Str] = ty.Str
	}
	approverSet := append([]string(nil), s.Approvers...)
	if len(approverSet) == 0 {
		for id := range manApprovers {
			approverSet = append(approverSet, id)
		}
	}
	sort.Strings(approverSet)
	setTypes := map[string]bool{}
	for _, id := range approverSet {
		ty, ok := manApprovers[id]
		if !ok {
			bad("settings.approvers names %s, who is not an approver in manifest %d: approvers are added at a "+
				"root ceremony", id, man.Serial)
		}
		setTypes[ty] = true
	}

	groups := map[string][]string{} // group -> nodes
	nodeGroup := map[string]string{}
	for _, m := range topo.Members {
		groups[m.Group] = append(groups[m.Group], m.Node)
		nodeGroup[m.Node] = m.Group
	}
	for id := range src.Nodes {
		if _, ok := nodeGroup[id]; !ok {
			bad("[nodes.%s]: no such node in topology %d", id, topo.Serial)
		}
	}

	// Targets and people.
	for id, tg := range src.Targets {
		if !reID.MatchString(id) {
			bad("target id %q: lower case letters, digits and hyphens", id)
		}
		if strings.TrimSpace(tg.Title) == "" {
			bad("target %s has no title: people read titles, not addresses", id)
		}
		if !kinds[tg.Kind] {
			bad("target %s: kind %q is not a rule kind (ssh, rdp, winps, netconf, gnmi, https, k8s, db, vnc, "+
				"spice, modbus)", id, tg.Kind)
		}
		if _, ok := groups[tg.Group]; !ok {
			bad("target %s: group %q has no nodes in topology %d", id, tg.Group, topo.Serial)
		}
		if a := strings.ToLower(tg.Address); strings.HasPrefix(a, "udp:") || strings.HasSuffix(a, "/udp") {
			r := refused[-1]
			bad("target %s (%s): %s are refused, because %s (data/refuse-list.toml)", id, tg.Address, r.What, r.Why)
		}
		if tg.Kind == "rdp" && !tg.NLATLS {
			r := refused[-2]
			bad("target %s: %s is refused, because %s (data/refuse-list.toml). Set nla_tls = true on the target once "+
				"you have checked that it requires both", id, r.What, r.Why)
		}
		if tg.Kind != "rdp" && tg.NLATLS {
			bad("target %s: nla_tls is a declaration for rdp targets only", id)
		}
		if i := strings.LastIndex(tg.Address, ":"); i > 0 {
			if port, err := strconv.Atoi(tg.Address[i+1:]); err == nil {
				if r, ok := refused[port]; ok {
					bad("target %s (%s): port %d is refused: %s, because %s (data/refuse-list.toml)", id,
						tg.Address, port, r.What, r.Why)
				}
			}
		}
	}
	for id, ps := range src.People {
		pr := ps.principal(id)
		if !rePrincipal.MatchString(pr) || strings.TrimSpace(ps.Name) == "" {
			bad("person %s: needs a name and a principal (the login name, lower case)", id)
		}
	}

	// Rules: check each once, then place its parts on the nodes of its path.
	type placed struct {
		rule  jcss.Obj
		id    string
		title string
		bg    bool
	}
	perNode := map[string][]placed{}
	ruleIDs := make([]string, 0, len(src.Rules))
	for id := range src.Rules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	bundleTTL := s.TicketTTLMaxHrs * 3600
	standing := num(man, "standing_after_s")
	var lines, titles []string
	for _, id := range ruleIDs {
		r := src.Rules[id]
		if !reID.MatchString(id) || len(id) > 28 {
			bad("rule id %q: lower case letters, digits and hyphens, at most 28 characters (the compiler adds "+
				"-hop for path steps)", id)
			continue
		}
		tg, okT := src.Targets[r.Target]
		ps, okP := src.People[r.Who]
		switch {
		case strings.TrimSpace(r.Title) == "":
			bad("rule %s has no title: say in words what it allows", id)
		case !okT:
			bad("rule %s: target %q is not defined under [targets]", id, r.Target)
		case !okP:
			bad("rule %s: who %q is not defined under [people]", id, r.Who)
		}
		if !okT || !okP {
			continue
		}
		path := r.Path
		if len(path) == 0 {
			path = []string{tg.Group}
		}
		if path[len(path)-1] != tg.Group {
			bad("rule %s: the path must end at %s, the group that dials %s", id, tg.Group, r.Target)
			continue
		}
		if len(path) > s.PathMax {
			bad("rule %s: a path of %d groups is longer than path_max %d", id, len(path), s.PathMax)
		}
		seen := map[string]bool{}
		for _, g := range path {
			if _, ok := groups[g]; !ok || seen[g] {
				bad("rule %s: path group %q is unknown or repeated", id, g)
			}
			seen[g] = true
		}
		scope, view := r.Scope, r.ViewEnforced
		if tg.Kind == "modbus" {
			if scope != "view" || (view != "" && view != "node") {
				bad("rule %s: a Modbus rule is view-only and the node enforces it (scope view); writes are refused", id)
			}
			view = "node"
		}
		if scope != "view" && scope != "control" {
			bad("rule %s: scope is view or control", id)
		}
		if scope == "view" && view != "target" && view != "client" && view != "node" {
			bad("rule %s: a view rule says who keeps it view-only: view_enforced = target (the target's own "+
				"read-only account) or client", id)
		}
		if view == "node" && tg.Kind != "modbus" {
			bad("rule %s: only a Modbus rule can be enforced by the node", id)
		}
		k := r.Approvals
		types := append([]string(nil), r.ApprovalTypes...)
		if len(types) == 0 {
			types = []string{"fido"}
		}
		sort.Strings(types)
		if k < 1 || k > 8 {
			bad("rule %s: approvals is 1 to 8", id)
		}
		if view == "client" && k < 2 {
			bad("rule %s: view kept by the client needs at least 2 approvals: a modified page turns view into "+
				"control", id)
		}
		for _, ty := range types {
			if !setTypes[ty] {
				bad("rule %s: nobody in the approver set approves with %s, so nobody could approve this rule", id, ty)
			}
		}
		ttl := r.MaxHours * 3600
		if r.MaxHours < 1 || ttl > bundleTTL {
			bad("rule %s: max_hours is 1 to %d (ticket_ttl_max_hours)", id, s.TicketTTLMaxHrs)
		}
		if int64(ttl) > standing {
			warn("rule %s allows windows over %d hours: such access is reported as standing", id, standing/3600)
		}
		if view == "client" {
			warn("rule %s keeps view-only in the client: a modified page could control the target; it needs "+
				"%d approvals", id, k)
		}
		approvals := jcss.Obj{"k": k, "types": types}
		pr := ps.principal(r.Who)
		verb := "control"
		if scope == "view" {
			verb = "watch"
		}
		var names []string
		for _, a := range approverSet {
			if inSet(types, manApprovers[a]) {
				names = append(names, a)
			}
		}
		lines = append(lines, fmt.Sprintf("%s: %s (%s), principal %s, may %s %s (%s, %s) through %s, approved by %d "+
			"of %s, for at most %d hours.", r.Title, ps.Name, ps.Org, pr, verb, tg.Title, tg.Address, tg.Kind,
			strings.Join(path, " > "), k, strings.Join(names, ", "), r.MaxHours))
		titles = append(titles, r.Title)
		for i, g := range path {
			pred := []string{"client"}
			if i > 0 {
				pred = []string{path[i-1]}
			}
			var ru jcss.Obj
			rid := id
			if i < len(path)-1 {
				rid = id + "-hop"
				ru = jcss.Obj{"id": rid, "principal": pr, "kind": "hop", "target": path[i+1], "pred": pred,
					"approvals": approvals, "scope": "control", "origins": []string{"native"}}
			} else {
				ru = jcss.Obj{"id": rid, "principal": pr, "kind": tg.Kind, "target": tg.Address, "pred": pred,
					"approvals": approvals, "scope": scope, "origins": []string{"native"}}
				if scope == "view" {
					ru["view_enforced"] = view
				}
				if ttl < bundleTTL {
					ru["ticket_ttl_max_s"] = ttl
				}
				if tg.Account != "" {
					ru["account"] = base64.StdEncoding.EncodeToString([]byte(tg.Account))
				}
				if tg.Name != "" {
					ru["name"] = tg.Name
					d := tg.DNSSEC
					if d == "" {
						d = "not_required"
					}
					ru["dnssec"] = d
				}
			}
			for _, n := range groups[g] {
				perNode[n] = append(perNode[n], placed{ru, rid, r.Title, r.BreakGlass && i == len(path)-1})
			}
		}
	}

	var deny []any
	for i, d := range src.Deny {
		until, err := time.Parse("2006-01-02", d.Until)
		if err != nil || strings.TrimSpace(d.What) == "" {
			bad("deny entry %d: needs what (in words) and until (YYYY-MM-DD)", i+1)
			continue
		}
		e := jcss.Obj{"until": until.Unix()}
		switch {
		case d.Cert != "" && d.Key == "" && d.Ticket == "":
			e["t"], e["ca"], e["serial"] = "cert", d.Cert, d.Serial
		case d.Key != "" && d.Cert == "" && d.Ticket == "":
			e["t"], e["key"] = "key", d.Key
		case d.Ticket != "" && d.Cert == "" && d.Key == "":
			e["t"], e["ticket"] = "ticket", d.Ticket
		default:
			bad("deny entry %d (%s): give exactly one of cert_ca with cert_serial, key, or ticket", i+1, d.What)
			continue
		}
		deny = append(deny, e)
	}
	// Draft 7: deny is a set sorted by identity (the entry without until); one identity twice is refused, because
	// the node would refuse the whole policy.
	sorted := make([]jcss.Obj, len(deny))
	for i, e := range deny {
		sorted[i] = e.(jcss.Obj)
	}
	objects.SortDeny(sorted)
	deny = deny[:0]
	for i, e := range sorted {
		if i > 0 && bytes.Equal(objects.DenyID(sorted[i-1]), objects.DenyID(e)) {
			bad("deny: two entries revoke the same %s; keep one, with the later until", e["t"])
			continue
		}
		deny = append(deny, e)
	}

	holders, hw := holderEnvelopes(dir, st.State)
	warnings = append(warnings, hw...)
	if s.OnStale == "serve" {
		warn("on_stale = serve: after the warn date (day %d) nodes keep serving the last policy until it expires "+
			"(day %d); on_stale = refuse stops access at the warn date", s.WarnDays, s.BundleDays)
	}
	if s.PredAuth != "key" {
		warn("pred_auth is not key: SPEC draft 7 requires the signed hop statement (pred_auth = key)")
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("the policy source has %d problems:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}

	mref := jcss.Obj{"serial": int64(man.Serial), "digest": objects.Digest(man.Payload)}
	tref := jcss.Obj{"serial": int64(topo.Serial), "digest": objects.Digest(topo.Payload)}
	out := &Compiled{Policies: map[string][]byte{}, Index: map[string]map[string]string{}}
	nodes := make([]string, 0, len(nodeGroup))
	for n := range nodeGroup {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	served := map[string][]string{}
	for _, n := range nodes {
		m := topo.Member(n)
		listen := append([]string(nil), m.Listen...)
		if ns, ok := src.Nodes[n]; ok && len(ns.Listen) > 0 {
			listen = append([]string(nil), ns.Listen...)
		}
		sort.Strings(listen)
		ps := perNode[n]
		sort.Slice(ps, func(i, j int) bool { return ps[i].id < ps[j].id })
		var rules []any
		var bg []string
		principals := map[string]bool{}
		out.Index[n] = map[string]string{}
		for _, x := range ps {
			rules = append(rules, x.rule)
			out.Index[n][x.id] = x.title
			principals[x.rule["principal"].(string)] = true
			if x.bg {
				bg = append(bg, x.id)
			}
			served[x.title] = append(served[x.title], n)
		}
		if rules == nil {
			rules = []any{}
		}
		var hs []any
		for _, h := range holders {
			if principals[h.principal] {
				hs = append(hs, base64.StdEncoding.EncodeToString(h.env))
			}
		}
		if hs == nil {
			hs = []any{}
		}
		d := deny
		if d == nil {
			d = []any{}
		}
		pol := jcss.Obj{"v": 1, "typ": objects.TypPolicy, "manifest": mref, "topology": tref,
			"min_version": s.MinVersion, "listen": listen,
			"limits": jcss.Obj{"skew_s": s.SkewS, "path_max": s.PathMax, "cert_ttl_max_s": s.CertTTLMaxHours * 3600,
				"ticket_ttl_max_s": bundleTTL, "channels_max": s.ChannelsMax, "conns_per_pred_max": s.ConnsPerPredMax},
			"on_audit_full": s.OnAuditFull, "on_stale": s.OnStale, "on_unsynced": s.OnUnsynced,
			"approver_set": approverSet, "rules": rules, "deny": d, "acceptances": []any{}, "holders": hs}
		if s.KexMin != "" {
			pol["kex_min"] = s.KexMin
		}
		pol["pred_auth"] = s.PredAuth
		if len(bg) > 0 && s.BreakGlassHours > 0 {
			sort.Strings(bg)
			pol["break_glass"] = jcss.Obj{"max_after_s": s.BreakGlassHours * 3600, "rules": bg,
				"via_front": s.BreakGlassFront}
			if len(s.BreakGlassFrom) > 0 {
				pol["break_glass"].(jcss.Obj)["sources"] = sortedCopy(s.BreakGlassFrom)
			}
		}
		b, err := jcss.Encode(pol)
		if err != nil {
			return nil, fmt.Errorf("node %s: a value is not printable ASCII: %w", n, err)
		}
		if err := objects.CheckPolicy(st.State, n, b); err != nil {
			return nil, fmt.Errorf("node %s: the node would refuse this policy (%w): check the listen addresses, "+
				"settings ranges and target addresses", n, err)
		}
		out.Policies[n] = b
	}
	out.Warnings = warnings
	enrolled := map[string]bool{}
	for _, h := range holders {
		enrolled[h.principal] = true
	}
	out.Preview = preview(dir, p, src, st.State, man, topo, lines, titles, served, warnings, out, enrolled)
	return out, nil
}

func (ps PersonSource) principal(id string) string {
	if ps.Principal != "" {
		return ps.Principal
	}
	return id
}

func inSet(set []string, s string) bool {
	for _, x := range set {
		if x == s {
			return true
		}
	}
	return false
}

func num(m *objects.Manifest, name string) int64 { v, _ := m.V.Get(name); return int64(v.Num) }

type holderEnv struct {
	principal string
	env       []byte
}

// holderEnvelopes reads holders/*.json (holder envelopes from enrolment, order step 5), keeps those that verify now,
// and warns about the others.
func holderEnvelopes(dir string, st *objects.FleetState) ([]holderEnv, []string) {
	files, _ := filepath.Glob(filepath.Join(dir, "holders", "*.json"))
	sort.Strings(files)
	var out []holderEnv
	var warns []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		h, err := objects.VerifyHolderKept(st, b)
		if err != nil {
			warns = append(warns, fmt.Sprintf("holder file %s does not verify (%v): left out", filepath.Base(f), err))
			continue
		}
		out = append(out, holderEnv{h.Principal, b})
	}
	return out, warns
}

// preview is what the owner reads before approving. The words come from the labels; the per-node sections and the
// changes come from the compiled bytes themselves, every member, so nothing the bytes grant is left out of what
// people read (red team CT-3). Labels only annotate.
func preview(dir string, p *Plan, src *Source, st *objects.FleetState, man *objects.Manifest, topo *objects.Topology,
	lines, titles []string, served map[string][]string, warnings []string, c *Compiled, enrolled map[string]bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Policy for %s, compiled against manifest %d and topology %d.\nSource digest: %s\n\n",
		safe(p.Label), man.Serial, topo.Serial, src.Digest)
	b.WriteString("In words (from the titles in the source):\n")
	if len(lines) == 0 {
		b.WriteString("No rules: every node refuses every access.\n")
	}
	for i, l := range lines {
		ns := uniq(served[titles[i]])
		fmt.Fprintf(&b, "- %s Served by %s.\n", safe(l), strings.Join(ns, ", "))
	}
	nodes := make([]string, 0, len(c.Policies))
	for n := range c.Policies {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	b.WriteString("\nWhat each node will enforce (from the compiled policy bytes, every member):\n")
	// Lines every node has are printed once; each node then lists only its own lines. Every line of every node is
	// still printed where it applies (CT-3), without repeating the shared ones per node (UX run U9).
	var changes []string
	rendered := map[string][]string{}
	count := map[string]int{}
	for _, n := range nodes {
		rendered[n] = RenderPolicy(c.Policies[n], c.Index[n])
		for _, l := range uniq(sortedCopy(rendered[n])) {
			count[l]++
		}
	}
	shared := map[string]bool{}
	if len(nodes) > 1 {
		var common []string
		for _, l := range rendered[nodes[0]] {
			if count[l] == len(nodes) && !shared[l] {
				shared[l] = true
				common = append(common, l)
			}
		}
		if len(common) > 0 {
			fmt.Fprintf(&b, "\nOn all %d nodes:\n", len(nodes))
			for _, l := range common {
				b.WriteString("  " + l + "\n")
			}
		}
	}
	for _, n := range nodes {
		now := rendered[n]
		fmt.Fprintf(&b, "\n%s, policy %s:\n", n, objects.Digest(c.Policies[n]))
		own := 0
		for _, l := range now {
			if !shared[l] {
				b.WriteString("  " + l + "\n")
				own++
			}
		}
		if own == 0 {
			b.WriteString("  nothing beyond the lines on all nodes\n")
		}
		changes = append(changes, changesSince(dir, st, n, now, c.Index[n])...)
	}
	var unenrolled []string
	for _, r := range src.Rules {
		if ps, ok := src.People[r.Who]; ok && !enrolled[ps.principal(r.Who)] {
			unenrolled = append(unenrolled, safe(ps.Name))
		}
	}
	sort.Strings(unenrolled)
	if u := uniq(unenrolled); len(u) > 0 {
		warnings = append(warnings, "no enrolled key yet for "+strings.Join(u, ", ")+": their access is refused "+
			"until enrolment (order step 5)")
	}
	b.WriteString("\nChanges against what each node was last signed (bundles/<node>/<newest>.json, verified):\n")
	for _, l := range changes {
		b.WriteString(l + "\n")
	}
	if len(warnings) > 0 {
		b.WriteString("\nWarnings:\n")
		for _, w := range warnings {
			b.WriteString("- " + safe(w) + "\n")
		}
	}
	return b.String()
}

func uniq(s []string) []string {
	var out []string
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// safe makes a label safe to print: control characters (CR, LF, ESC and the rest) are shown escaped, so a title
// cannot forge or hide a line of the preview or a summary (red team CT-5).
func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			fmt.Fprintf(&b, "\\x%02x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// RenderPolicy writes a node policy as lines, one per rule, deny entry, holder and setting, with every member of the
// bytes in sorted order. Two policies render alike only when their members are alike; titles (rule id -> title)
// are annotations and never replace a member.
func RenderPolicy(pol []byte, titles map[string]string) []string {
	v, err := jcss.Parse(pol, jcss.Options{MaxBytes: objects.PolicyCap})
	if err != nil {
		return []string{"(policy bytes do not parse: " + err.Error() + ")"}
	}
	var out []string
	for _, m := range v.Obj {
		switch m.Name {
		case "v", "typ":
		case "rules":
			for i := range m.Val.Arr {
				r := &m.Val.Arr[i]
				id := ""
				if x, ok := r.Get("id"); ok {
					id = x.Str
				}
				t := titles[id]
				if t == "" {
					t = "no title in the source"
				}
				out = append(out, fmt.Sprintf("rule %s (%s): %s", id, safe(t), flat(r, "id")))
			}
		case "deny":
			for i := range m.Val.Arr {
				out = append(out, "deny: "+flat(&m.Val.Arr[i]))
			}
			if len(m.Val.Arr) == 0 {
				out = append(out, "deny: none")
			}
		case "holders":
			for _, e := range m.Val.Arr {
				out = append(out, "holder: "+holderLine(e.Str))
			}
			if len(m.Val.Arr) == 0 {
				out = append(out, "holders: none (every access is refused until enrolment)")
			}
		case "acceptances":
			for _, e := range m.Val.Arr {
				raw, _ := base64.StdEncoding.DecodeString(e.Str)
				out = append(out, "acceptance: "+objects.Digest(raw))
			}
		default:
			out = append(out, m.Name+": "+val(&m.Val, m.Name))
		}
	}
	return out
}

func holderLine(b64s string) string {
	raw, err := base64.StdEncoding.DecodeString(b64s)
	if err != nil {
		return "(not base64)"
	}
	e, err := envelope.Parse(raw, objects.HolderCap)
	if err != nil {
		return "(not an envelope) " + objects.Digest(raw)
	}
	v, err := jcss.Parse(e.Payload, jcss.Options{})
	if err != nil {
		return "(payload does not parse) " + objects.Digest(raw)
	}
	return flat(v) + ", envelope " + objects.Digest(raw)
}

// flat writes an object's members as name=value, sorted (the order JCS-S already has), skipping the names given.
func flat(v *jcss.Value, skip ...string) string {
	var parts []string
	for _, m := range v.Obj {
		if inSet(skip, m.Name) {
			continue
		}
		parts = append(parts, m.Name+"="+val(&m.Val, m.Name))
	}
	return strings.Join(parts, " ")
}

func val(v *jcss.Value, name string) string {
	switch v.Kind {
	case jcss.String:
		if name == "account" { // base64 of the target account name: shown decoded, quoted
			if raw, err := base64.StdEncoding.DecodeString(v.Str); err == nil {
				return "account:" + strconv.Quote(string(raw))
			}
		}
		return strconv.Quote(v.Str)
	case jcss.Number:
		return strconv.FormatUint(v.Num, 10)
	case jcss.Bool:
		return strconv.FormatBool(v.Bool)
	case jcss.Array:
		var parts []string
		for i := range v.Arr {
			parts = append(parts, val(&v.Arr[i], name))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case jcss.Object:
		return "{" + flat(v) + "}"
	}
	return "?"
}

// changesSince compares a node's new policy, rendered, with the policy bytes of the newest bundle the fleet signed
// for it, verified against the fleet's own chains (red team CT-4): not with a file a compile writes, so compiling
// twice cannot hide a change, and every member counts, not only titles.
func changesSince(dir string, st *objects.FleetState, node string, now []string, titles map[string]string) []string {
	f, err := newestBundleFile(dir, node)
	if err != nil {
		return []string{"  " + node + ": first policy (no signed bundle yet); everything above is new"}
	}
	blob, err := os.ReadFile(f)
	if err != nil {
		return []string{"  " + node + ": " + err.Error()}
	}
	old, serial, err := objects.SignedPolicy(st, node, blob)
	if err != nil {
		return []string{fmt.Sprintf("  %s: %s does not verify as this fleet's bundle for %s (%v): no baseline, "+
			"treat everything above as new and find out who wrote that file", node, filepath.Base(f), node, err)}
	}
	was := RenderPolicy(old, titles)
	in := func(l string, set []string) bool { return inSet(set, l) }
	var out []string
	for _, l := range was {
		if !in(l, now) {
			out = append(out, "  "+node+" - "+l)
		}
	}
	for _, l := range now {
		if !in(l, was) {
			out = append(out, "  "+node+" + "+l)
		}
	}
	if len(out) == 0 {
		return []string{fmt.Sprintf("  %s: no change against bundle %d", node, serial)}
	}
	return append([]string{fmt.Sprintf("  %s, against bundle %d (- removed, + added):", node, serial)}, out...)
}

// WriteCompiled writes compiled/<node>.json (policy bytes) and compiled/preview.txt. It writes no baseline: changes
// are always judged against the signed bundles.
func WriteCompiled(dir string, c *Compiled) error {
	for n, b := range c.Policies {
		if err := writeAtomic(filepath.Join(dir, "compiled", n+".json"), b); err != nil {
			return err
		}
	}
	return writeAtomic(filepath.Join(dir, "compiled", "preview.txt"), []byte(c.Preview))
}

// ExampleSource is a starting policy source for one site, written by `compile -example`.
const ExampleSource = `# Policy source. Titles are what people read.

[settings]
min_version = "1.1.0"
bundle_days = 7
warn_days = 5
on_stale = "refuse"
on_unsynced = "serve"
on_audit_full = "close"
pred_auth = "key"
skew_s = 60
path_max = 4
cert_ttl_max_hours = 1
ticket_ttl_max_hours = 24
channels_max = 16
conns_per_pred_max = 64
# approvers = ["ingrid", "pieter"]   # default: every approver in the manifest

[targets.plc-1]
title = "PLC 1 on line 2, Lelystad"
address = "10.0.3.10:502"
kind = "modbus"
group = "edge"

[people.youssef]
name = "Youssef"
org = "Brinkmann"

[rules.brinkmann-watch-plc1]
title = "Brinkmann may watch PLC 1 at Lelystad"
who = "youssef"
target = "plc-1"
scope = "view"
approvals = 1
max_hours = 4
`

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}
