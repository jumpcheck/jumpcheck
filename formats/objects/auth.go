package objects

import (
	"bytes"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// NodeState is what a node keeps between authentications: the bundle in force, every acceptance it ever applied
// (VQ36), the session ids it has seen, the break-glass nonces it has spent, and the last authenticated session.
type NodeState struct {
	Bundle  *Bundle
	Known   []*Acceptance
	SIDs    map[string]bool
	Spent   map[string]bool
	Session *Session
	Floor   int64 // the persisted time floor F of section 1.5

	ResetNonce []byte        // the heartbeat's reset_nonce, 16 bytes, replaced after each applied time reset
	BuildTime  int64         // the binary's build time: no reset lowers the floor below it (section 9)
	Reset      *PendingReset // an applied time reset waiting for its follow-up bundle; nil: none
}

// ApplyBundle makes a verified bundle the one in force: the floor rises to its issued time, and the acceptances
// it carries join the persisted acceptance state (VQ36).
func (st *FleetState) ApplyBundle(b *Bundle) {
	st.Node.Bundle, st.Bundle.HighWater, st.Bundle.Approval = b, b.Serial, b.Approval
	st.Node.Reset = nil // VerifyBundle held a pending reset's bundle to its bounds
	st.Node.Known = append(st.Node.Known, b.Acceptances...)
	if i := num(b.Wrapper, "issued"); i > st.Node.Floor {
		st.Node.Floor = i
	}
}

// SetClock records the host clock: while it is synchronised the floor rises to min(now - skew, not_after of the
// bundle in force) (section 1.5, SF-18).
func (st *FleetState) SetClock(synced bool) {
	if !synced || st.Node.Bundle == nil || st.Node.Reset != nil { // a pending reset: the floor is not raised (section 9)
		return
	}
	f := st.Now - st.Skew
	if na := num(st.Node.Bundle.Wrapper, "not_after"); na < f {
		f = na
	}
	if f > st.Node.Floor {
		st.Node.Floor = f
	}
}

// BundleEnd is when the bundle in force stops carrying ticketed sessions: its not_after + skew_s (section 1.5).
// Opens from then on are bundle_expired, and live channels that are not break-glass close then.
func BundleEnd(st *FleetState) int64 { return num(st.Node.Bundle.Wrapper, "not_after") + st.Skew }

func (st *FleetState) clockRegress() bool { return st.Now < st.Node.Floor-st.Skew }

// Session is an authenticated connection: what step 13 needs for each open.
type Session struct {
	Path     []string
	Pos      int
	Final    bool
	ExitRule *jcss.Value
	To       *jcss.Value
	Topology *Topology
	Break    bool
	// NotAfter is the ticket segment's not_after (0 for break-glass): opens and live channels end at
	// NotAfter + skew (J1, Z1); the certificate's valid_before may be later.
	NotAfter int64
	TicketID string
	Rule     *jcss.Value // the rule that admitted the session at this position
	Scope    string
	Origin   string
	// Break-glass (N7, decision 2026-12-07): the nonce this session spent, and the end of its window
	// (not_after + max_after_s): opens stop there, and the node ends the session then.
	Nonce      string
	BreakFrom  int64 // the bundle's not_after: the break_glass record's after_s counts from here
	BreakUntil int64
	// Seg is the index of the ticket segment this node checked, Holder the holder key fingerprint, and PredNode the
	// node whose hop statement step 11 verified (H16; empty under pred_auth address).
	Seg      int
	Holder   string
	PredNode string
	// SessionKey is the fingerprint of the certified key of a browser-origin session (section 12.3 step 11: one
	// connection per session key on a node); empty for native sessions.
	SessionKey string
}

// AuthRequest is one SSH publickey authentication: the certificate, and for a signed request the session id and
// the user's signature (both nil for a public-key query).
type AuthRequest struct {
	Cert    []byte
	SID     []byte
	UserSig []byte
	Source  string
	User    string // the SSH user name as sent
	// Front: the login arrived on a front listener (H15). Source is then empty: the address a front claims carries
	// no authority (H-D1); only position 0 from client passes, and break-glass only with break_glass.via_front.
	Front bool
	// Hop is the statement envelope the previous node sent before its SSH version, and Nonce the value this node
	// sent first on the connection (H16, decision R-D2); both empty on other arrivals.
	Hop, Nonce []byte
}

func (b *Bundle) rules() []*jcss.Value {
	rs, _ := b.Policy.Get("rules")
	out := make([]*jcss.Value, len(rs.Arr))
	for i := range rs.Arr {
		out[i] = &rs.Arr[i]
	}
	return out
}

func (b *Bundle) browserNode() bool {
	for _, r := range b.rules() {
		o, _ := r.Get("origins")
		for _, e := range o.Arr {
			if e.Str == "browser" {
				return true
			}
		}
	}
	return false
}

func setHas(v *jcss.Value, name, s string) bool {
	m, ok := v.Get(name)
	if !ok {
		return false
	}
	for _, e := range m.Arr {
		if e.Str == s {
			return true
		}
	}
	return false
}

// caOf finds the CA: a manifest issuer (local), an acceptance in force (peer), or only a persisted acceptance.
func caOf(st *FleetState, man *Manifest, c *Cert) (local bool, acc *Acceptance, err error) {
	iss, _ := man.V.Get("issuers")
	for i := range iss.Arr {
		if k, _ := ParseKey(str(&iss.Arr[i], "ca")); k != nil && bytes.Equal(k.Pub.Marshal(), c.CAWire) {
			return true, nil, nil
		}
	}
	find := func(list []*Acceptance) *Acceptance {
		for _, a := range list {
			cas, _ := a.V.Get("peer_cas")
			for i := range cas.Arr {
				if k, _ := ParseKey(str(&cas.Arr[i], "ca")); k != nil && bytes.Equal(k.Pub.Marshal(), c.CAWire) {
					return a
				}
			}
		}
		return nil
	}
	if a := find(st.Node.Bundle.Acceptances); a != nil && !a.Withdrawn {
		return false, a, nil
	}
	if find(st.Node.Known) != nil || find(st.Node.Bundle.Acceptances) != nil {
		return false, nil, reason.New(reason.AcceptanceMissing)
	}
	return false, nil, reason.New(reason.CertCaUnknown)
}

func caRefreshAfter(a *Acceptance, caWire []byte) int64 {
	cas, _ := a.V.Get("peer_cas")
	for i := range cas.Arr {
		if k, _ := ParseKey(str(&cas.Arr[i], "ca")); k != nil && bytes.Equal(k.Pub.Marshal(), caWire) {
			return num(&cas.Arr[i], "refresh_after")
		}
	}
	return 0
}

// Auth decides one authentication on this node (sections 13.1 and 6.1, steps 1 to 12).
func Auth(st *FleetState, req AuthRequest) error {
	sess, err := auth(st, req, nil)
	if err == nil && sess != nil {
		st.Node.SIDs[string(req.SID)] = true
		st.Node.Session = sess
	}
	return err
}

// BrowserNode reports whether this node's bundle has a rule with browser in origins (section 13.1 step 2): only such
// a node offers the P-256 certificate type at all.
func (st *FleetState) BrowserNode() bool {
	return st.Node.Bundle != nil && st.Node.Bundle.browserNode()
}

// PreSignature runs section 13.1 steps 1 to 5 for a certificate: everything that comes before the user's signature,
// the CA signature included. An SSH server calls it before its library verifies a P-256 user signature, so no ECDSA
// math happens for a certificate the node would refuse on its type, its extension name, its CA or its CA signature.
func PreSignature(st *FleetState, cert []byte) error {
	man, err := st.Stored()
	if err != nil {
		return err
	}
	c, err := ParseCert(cert, st.BrowserNode())
	if err != nil {
		return err
	}
	if err := c.caKeyType(); err != nil {
		return err
	}
	if _, _, err := caOf(st, man, c); err != nil {
		return err
	}
	return c.caSignature()
}

// Recheck runs steps 1 to 12 again for a live session after a bundle load (section 5: channels whose rule,
// certificate, ticket, holder or acceptance no longer passes are closed within one sync; Z2, F3). The session id is
// already in the replay set and a break-glass nonce is already spent, so neither is checked or written; a
// break-glass session keeps the window of the bundle that admitted it, and still needs its rule in the new
// bundle's break_glass rules. The node state is not changed.
func Recheck(st *FleetState, req AuthRequest, prev *Session) (*Session, error) {
	if prev == nil || req.UserSig == nil {
		return nil, invalid()
	}
	return auth(st, req, prev)
}

func auth(st *FleetState, req AuthRequest, prev *Session) (*Session, error) {
	b := st.Node.Bundle
	if st.Node.Reset != nil {
		return nil, reason.New(reason.ResetPending)
	}
	if st.clockRegress() {
		return nil, reason.New(reason.ClockRegress)
	}
	man, err := st.Stored()
	if err != nil {
		return nil, err
	}
	c, err := ParseCert(req.Cert, b.browserNode()) // steps 1 to 3
	if err != nil {
		return nil, err
	}
	if err := c.caKeyType(); err != nil { // step 4
		return nil, err
	}
	local, acc, err := caOf(st, man, c)
	if err != nil {
		return nil, err
	}
	if req.UserSig == nil {
		return nil, nil // a public-key query is answered after step 4
	}
	if err := c.caSignature(); err != nil { // step 5
		return nil, err
	}
	if err := c.verifyUser(req.SID, req.User, req.UserSig, c.verifyRequired()); err != nil { // step 6
		return nil, err
	}
	if prev == nil && st.Node.SIDs[string(req.SID)] {
		return nil, reason.New(reason.SidReplay)
	}
	// Step 7, with the peer checks of section 7 in its order.
	limits, _ := b.Policy.Get("limits")
	ttl := uint64(num(limits, "cert_ttl_max_s"))
	if c.Serial < 1 || c.Serial > 1<<53-1 {
		return nil, invalid()
	}
	if err := c.principalRule(); err != nil {
		return nil, err
	}
	user := c.Principals[0]
	if err := c.validity(ttl); err != nil {
		return nil, err
	}
	if err := c.optionRules(); err != nil {
		return nil, err
	}
	if st.Now+st.Skew < int64(c.After) {
		return nil, reason.New(reason.NotYetValid)
	}
	if st.Now >= int64(c.Before)+st.Skew {
		return nil, reason.New(reason.CertExpired)
	}
	bg, isBG := c.extValue(ExtBreakGlass)
	ticket, hasTicket := c.extValue(ExtTicket)
	if !isBG && !hasTicket {
		return nil, reason.New(reason.TicketMissing)
	}
	// Step 8: deny list.
	if b.denied("cert", c.CAFP(), c.Serial) || b.denied("key", c.KeyFP(), 0) {
		return nil, reason.New(reason.DenyListed)
	}
	// Step 9.
	var sess *Session
	if isBG {
		if req.Front && !b.bgViaFront() {
			return nil, reason.New(reason.FrontScope)
		}
		// break_glass.sources (draft 7, R15): the one network bound during an outage. A front arrival has no source
		// with authority, so it cannot be inside the set.
		if src, ok := b.bgSources(); ok && (req.Front || !inPrefixes(src, req.Source)) {
			return nil, reason.New(reason.PathPredecessor)
		}
		sess, err = breakGlass(st, b, local, bg, user, prev)
	} else {
		sess, err = ticketSteps(st, man, b, c, local, acc, user, req.Source, ticket, req.Front, req.Hop, req.Nonce)
	}
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// predAuthKey: the policy says pred_auth key (H16): previous hops prove themselves by a signed statement.
func (b *Bundle) predAuthKey() bool {
	v, ok := b.Policy.Get("pred_auth")
	return ok && v.Str == "key"
}

// bgViaFront: the bundle lets break-glass certificates in through a front listener (P3-D1: signed opt-in).
func (b *Bundle) bgViaFront() bool {
	bg, ok := b.Policy.Get("break_glass")
	if !ok {
		return false
	}
	v, ok := bg.Get("via_front")
	return ok && v.Bool
}

// bgSources is the bundle's break_glass.sources, if it has one.
func (b *Bundle) bgSources() (*jcss.Value, bool) {
	bg, ok := b.Policy.Get("break_glass")
	if !ok {
		return nil, false
	}
	return bg.Get("sources")
}

// denied looks up a deny entry: cert by CA fingerprint and serial, key by fingerprint, ticket by id.
func (b *Bundle) denied(t, id string, serial uint64) bool {
	d, _ := b.Policy.Get("deny")
	for i := range d.Arr {
		e := &d.Arr[i]
		if str(e, "t") != t {
			continue
		}
		switch t {
		case "cert":
			if str(e, "ca") == id && uint64(num(e, "serial")) == serial {
				return true
			}
		case "key":
			if str(e, "key") == id {
				return true
			}
		case "ticket":
			if str(e, "ticket") == id {
				return true
			}
		}
	}
	return false
}

// breakGlass checks a break-glass certificate (section 13, VQ35): scope, principal, spent nonce, window.
func breakGlass(st *FleetState, b *Bundle, local bool, text []byte, user string, prev *Session) (*Session, error) {
	scope := reason.New(reason.BreakGlassScope)
	if !local {
		return nil, scope
	}
	v, err := jcss.Parse(text, jcss.Options{MaxBytes: 1024})
	if err != nil {
		return nil, err
	}
	nonce, err := jcss.DecodeB64(str(v, "nonce"), 16)
	if err != nil || len(nonce) != 16 || str(v, "typ") != "jumpcheck-break-glass-v1" || num(v, "v") != 1 {
		return nil, invalid()
	}
	bgObj, ok := b.Policy.Get("break_glass")
	if str(v, "node") != b.Node || !ok || !setHas(bgObj, "rules", str(v, "rule")) {
		return nil, scope
	}
	var rule *jcss.Value
	for _, r := range b.rules() {
		if str(r, "id") == str(v, "rule") {
			rule = r
		}
	}
	if rule == nil || str(rule, "kind") == "hop" || str(rule, "kind") == "exit" { // one node only (N7)
		return nil, scope
	}
	if str(rule, "principal") != user { // H17: the rule's own principal, as for a ticket (step 9)
		return nil, scope
	}
	key := string(nonce)
	if prev != nil { // a recheck: same nonce, the window of the bundle that admitted it
		if !prev.Break || prev.Nonce != key {
			return nil, scope
		}
		return &Session{Break: true, Rule: rule, Scope: "control", Origin: "native", Nonce: key,
			BreakFrom: prev.BreakFrom, BreakUntil: prev.BreakUntil}, nil
	}
	if st.Node.Spent[key] {
		return nil, reason.New(reason.BreakGlassSpent)
	}
	notAfter := num(b.Wrapper, "not_after")
	if st.Now < notAfter+st.Skew || st.Now >= notAfter+num(bgObj, "max_after_s") {
		return nil, reason.New(reason.BreakGlassWindow)
	}
	st.Node.Spent[key] = true
	return &Session{Break: true, Rule: rule, Scope: "control", Origin: "native", Nonce: key,
		BreakFrom: notAfter, BreakUntil: notAfter + num(bgObj, "max_after_s")}, nil
}

// ticketSteps is section 6.1 steps 1 to 12 for a native ticket.
func ticketSteps(st *FleetState, man *Manifest, b *Bundle, c *Cert, local bool, acc *Acceptance, user, source string,
	cdata []byte, front bool, hop, nonce []byte) (*Session, error) {
	topo, err := st.StoredTopology()
	if err != nil {
		return nil, err
	}
	s, _, err := verifySegment(st, man, b, cdata)
	if err != nil {
		return nil, err
	}
	v := s.V
	home := str(v, "home")
	// Step 5: certificate relation.
	if local != (s.Index == 0) {
		return nil, reason.New(reason.TicketChain)
	}
	if !local { // the checks of section 7, in its order (acceptance_missing came at step 4, VQ36)
		if acc.Peer != home {
			return nil, reason.New(reason.CertCaUnknown)
		}
		if st.Now >= caRefreshAfter(acc, c.CAWire)+st.Skew {
			return nil, reason.New(reason.PeerCaStale)
		}
		if !acc.Lists("principals", user) {
			return nil, reason.New(reason.PeerPrincipalUnmapped)
		}
		if t := num(acc.V, "cert_ttl_max_s"); int64(c.Before-c.After) > t {
			return nil, reason.New(reason.LifetimeExceeded)
		}
		if !acc.Lists("entry_nodes", b.Node) {
			return nil, reason.New(reason.EntryNodeNotAllowed)
		}
		if _, del := c.Extension(ExtDelegation); del || str(v, "origin") == "browser" { // SF-13
			return nil, reason.New(reason.OriginRefused)
		}
	}
	// Step 6: principal.
	want := user
	if acc != nil {
		want = str(acc.V, "label") + "/" + user
	}
	if s.Principal != want {
		return nil, reason.New(reason.TicketPrincipalMismatch)
	}
	// Step 7: holder. Browser origin: section 12.3 replaces it (the passkey is the holder, checked after step 12).
	_, hasDel := c.Extension(ExtDelegation)
	browser := str(v, "origin") == "browser"
	switch {
	case browser && !hasDel:
		return nil, reason.New(reason.DelegationMissing)
	case !browser && hasDel, hasDel && !b.browserNode():
		return nil, reason.New(reason.DelegationUnexpected)
	case !browser:
		if s.HolderFP != c.KeyFP() {
			return nil, reason.New(reason.TicketHolderMismatch)
		}
		if !b.holderInForce(home, user, s.HolderFP, st.Now, st.Skew) {
			return nil, reason.New(reason.HolderUnregistered)
		}
	}
	// Step 8: position.
	pos := -1
	for i, g := range s.Path {
		if g == b.Group {
			pos = i
		}
	}
	if pos < 0 {
		return nil, reason.New(reason.PathNotMember)
	}
	limits, _ := b.Policy.Get("limits")
	if int64(len(s.Path)) > num(limits, "path_max") {
		return nil, reason.New(reason.PathTooLong)
	}
	// Step 9: the rule at this position.
	last := pos == len(s.Path)-1
	_, toFleet := s.To.Get("fleet")
	var rule *jcss.Value
	for _, r := range b.rules() {
		if str(r, "principal") != s.Principal {
			continue
		}
		switch {
		case !last:
			if str(r, "kind") == "hop" && str(r, "target") == s.Path[pos+1] {
				rule = r
			}
		case toFleet:
			if str(r, "kind") == "exit" && str(r, "target") == str(s.To, "fleet") {
				rule = r
			}
		default:
			if str(r, "id") == str(s.To, "rule") && str(r, "kind") == str(s.To, "kind") && str(r, "target") == str(s.To, "target") {
				rule = r
			}
		}
		if rule != nil {
			break
		}
	}
	if rule == nil {
		return nil, reason.New(reason.RuleNoMatch)
	}
	// Scope: equal at the final rule. A hop or exit rule only grants transit, so a control rule there also carries a
	// view ticket; a view hop rule carries view tickets only (P2 decision record, consequence 1).
	if rs, ts := str(rule, "scope"), str(v, "scope"); rs != ts && !(rs == "control" && ts == "view" &&
		(str(rule, "kind") == "hop" || str(rule, "kind") == "exit")) {
		return nil, reason.New(reason.ScopeMismatch)
	}
	if !setHas(rule, "origins", str(v, "origin")) {
		return nil, reason.New(reason.OriginRefused)
	}
	ttl := num(limits, "ticket_ttl_max_s")
	if t, ok := rule.Get("ticket_ttl_max_s"); ok {
		ttl = int64(t.Num)
	}
	if num(v, "not_after")-num(v, "not_before") > ttl {
		return nil, reason.New(reason.LifetimeExceeded)
	}
	// Step 10: approvals.
	if err := countApprovals(st, man, b, s, rule, home); err != nil {
		return nil, err
	}
	// Step 11: predecessor.
	from, _ := v.Get("from")
	pred := reason.New(reason.PathPredecessor)
	predNode := ""
	if front && (pos != 0 || from.Kind != jcss.String) { // H15: a front proves no hop and no peer border
		return nil, reason.New(reason.FrontScope)
	}
	switch {
	case pos == 0 && from.Kind == jcss.String:
		if !setHas(rule, "pred", "client") {
			return nil, pred
		}
	case pos == 0:
		if a := st.inForceIn(b, home); a == nil || !a.Lists("peer_egress", source) {
			return nil, pred
		}
	case b.predAuthKey(): // H16: a signed hop statement, and the address of that same member where one is observed
		if !setHas(rule, "pred", s.Path[pos-1]) {
			return nil, pred
		}
		if predNode, err = verifyHop(st, topo, b.Node, hop, nonce, s.Path[pos-1], c.KeyFP(), s.TicketID, s.Index,
			pos-1, source); err != nil {
			return nil, err
		}
	default:
		ok := setHas(rule, "pred", s.Path[pos-1])
		found := false
		for _, m := range topo.Members {
			if m.Group == s.Path[pos-1] && contains(m.Egress, source) {
				found = true
			}
		}
		if !ok || !found {
			return nil, pred
		}
	}
	// Step 12: deny list (ticket id; the holder key was checked with the certificate).
	if b.denied("ticket", s.TicketID, 0) || b.denied("key", s.HolderFP, 0) {
		return nil, reason.New(reason.DenyListed)
	}
	sess := &Session{Path: s.Path, Pos: pos, Final: !toFleet, To: s.To, Topology: topo, NotAfter: num(v, "not_after"),
		TicketID: s.TicketID, Rule: rule, Scope: str(v, "scope"), Origin: str(v, "origin"), Seg: s.Index,
		Holder: s.HolderFP, PredNode: predNode}
	if browser { // section 12.3, after the ticket (13.1 step 9)
		if _, err := delegationSteps(st, man, b, c, s); err != nil {
			return nil, err
		}
		sess.SessionKey = c.KeyFP()
	}
	if last && toFleet {
		sess.ExitRule = rule
	}
	return sess, nil
}

// inForceIn returns the acceptance in force in this bundle for a peer.
func (st *FleetState) inForceIn(b *Bundle, peer string) *Acceptance {
	for _, a := range b.Acceptances {
		if a.Peer == peer && !a.Withdrawn {
			return a
		}
	}
	return nil
}

func (b *Bundle) holderInForce(home, principal, fp string, now, skew int64) bool {
	for _, h := range b.Holders {
		if h.Fleet == home && h.Principal == principal && h.KeyFP == fp && h.Kind == "native" &&
			h.Enrolled <= now+skew && now < h.NotAfter+skew {
			return true
		}
	}
	return false
}

// countApprovals is step 10 (and the template check of section 6.3).
func countApprovals(st *FleetState, man *Manifest, b *Bundle, s *Segment, rule *jcss.Value, home string) error {
	aks := approverKeys(man, b)
	var tplAcc *Acceptance
	if s.Template != "" {
		a := st.inForceIn(b, home)
		if a == nil {
			return reason.New(reason.TemplateMismatch)
		}
		tpls, _ := a.V.Get("templates")
		var tpl *jcss.Value
		if tpls != nil {
			for i := range tpls.Arr {
				if str(&tpls.Arr[i], "id") == s.Template {
					tpl = &tpls.Arr[i]
				}
			}
		}
		path, _ := s.V.Get("path")
		if tpl == nil {
			return reason.New(reason.TemplateMismatch)
		}
		tp, _ := tpl.Get("path")
		tt, _ := tpl.Get("to")
		if !jsonEqual(tp, path) || !jsonEqual(tt, s.To) {
			return reason.New(reason.TemplateMismatch)
		}
		tplAcc = a
	}
	ap, _ := rule.Get("approvals")
	types, _ := ap.Get("types")
	typeOK := func(t string) bool {
		for _, e := range types.Arr {
			if e.Str == t {
				return true
			}
		}
		return false
	}
	// One person counts once (I5, island red team 2026-12-08): approvals are counted per subject, so a person with a
	// primary and a spare token enrolled as two approvers meets k = 2 alone no more. A peer approver's subject is
	// in the peer's naming, so it is keyed by peer too.
	counted := map[string]map[string]bool{} // peer/subject -> the types that person signed with
	self, wrongType := false, false
	for _, raw := range s.cls.Signers {
		for _, a := range aks {
			if a.key == nil || string(a.key.Raw) != string(raw) {
				continue
			}
			if a.peer != "" && (tplAcc == nil || a.peer != tplAcc.Peer) {
				continue // a peer approver counts only through a matching template
			}
			subject := s.Principal // the principal in the approver's own naming
			if a.peer != "" {
				_, subject, _ = strings.Cut(s.Principal, "/")
			}
			if a.subject == subject {
				self = true
				continue
			}
			if !typeOK(a.typ) {
				wrongType = true
				continue
			}
			who := a.peer + "/" + a.subject
			if counted[who] == nil {
				counted[who] = map[string]bool{}
			}
			counted[who][a.typ] = true
		}
	}
	k := int(num(ap, "k"))
	enough := len(counted) >= k
	if min, ok := ap.Get("min"); ok && enough {
		enough = minMet(counted, min)
	}
	switch {
	case enough:
		return nil
	case self:
		return reason.New(reason.ApprovalSelf)
	case wrongType:
		return reason.New(reason.ApproverType)
	}
	return reason.New(reason.ApprovalsInsufficient)
}

// minMet reports whether each person can be given one of the types they signed with so that every count of min is
// met: a person counts once, also towards min (I5). It is a bipartite matching of the min slots (at most k, so at most
// 8) to persons, by augmenting paths: polynomial, whatever the number of signatures a requester attaches.
func minMet(counted map[string]map[string]bool, min *jcss.Value) bool {
	var slots []string // one entry per required approval of a type
	for _, m := range min.Obj {
		for i := 0; i < int(m.Val.Num); i++ {
			slots = append(slots, m.Name)
		}
	}
	var persons []map[string]bool
	for _, types := range counted {
		persons = append(persons, types)
	}
	owner := make([]int, len(persons)) // person -> slot index + 1, 0 when free
	var augment func(slot int, seen []bool) bool
	augment = func(slot int, seen []bool) bool {
		for p, types := range persons {
			if !types[slots[slot]] || seen[p] {
				continue
			}
			seen[p] = true
			if owner[p] == 0 || augment(owner[p]-1, seen) {
				owner[p] = slot + 1
				return true
			}
		}
		return false
	}
	for slot := range slots {
		if !augment(slot, make([]bool, len(persons))) {
			return false
		}
	}
	return true
}

// Open is step 13: the requested host:port literal must be a pinned successor of this position.
// synced is the host's clock state as reported at the open.
func Open(st *FleetState, target string, synced bool) error {
	s := st.Node.Session
	succ := reason.New(reason.PathSuccessor)
	if st.Node.Reset != nil {
		return reason.New(reason.ResetPending)
	}
	if st.clockRegress() {
		return reason.New(reason.ClockRegress)
	}
	b := st.Node.Bundle
	if b != nil && !synced && str(b.Policy, "on_unsynced") == "refuse" {
		return reason.New(reason.TimeUnsynced)
	}
	if s != nil && s.Break { // N7: the named rule's target only, inside the window; a stale bundle is the point
		if st.Now >= s.BreakUntil {
			return reason.New(reason.BreakGlassWindow)
		}
		if str(s.Rule, "target") == target {
			return nil
		}
		return succ
	}
	if b != nil && st.Now >= BundleEnd(st) { // S3: past not_after only break-glass sessions open (N8)
		return reason.New(reason.BundleExpired)
	}
	if b != nil && st.Now >= num(b.Wrapper, "warn_after")+st.Skew && str(b.Policy, "on_stale") == "refuse" {
		return reason.New(reason.BundleStale)
	}
	if s == nil {
		return succ
	}
	if s.NotAfter != 0 && st.Now >= s.NotAfter+st.Skew { // J1: the ticket ends before the certificate may
		return reason.New(reason.Expired)
	}
	switch {
	case s.Pos < len(s.Path)-1:
		for _, m := range s.Topology.Members {
			if m.Group == s.Path[s.Pos+1] && contains(m.Listen, target) {
				return nil
			}
		}
	case s.ExitRule != nil:
		if setHas(s.ExitRule, "peer_entry", target) {
			return nil
		}
	default:
		if str(s.To, "target") == target {
			return nil
		}
	}
	return succ
}
