package objects

import (
	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Read approval constants (SPEC-formats 10.6.1, draft 8 J2).
const (
	NSReadApproval     = "jumpcheck-read-approval-v1"
	ReadApprovalCap    = 1024
	ReadApprovalEnvCap = 4096
	// ReadApprovalLead is how long before the receipt a read approval may be signed: a person approves the request,
	// which may wait, while the receipt itself is good for 300 seconds.
	ReadApprovalLead = 86400
)

// readApproverV checks one manifest read approver: id, the person's principal, an sk-ssh-ed25519 key.
func readApproverV(v *jcss.Value) error {
	s := schema{{"id", true, idV()}, {"subject", true, strV(jcss.DefaultStr, rePrinc.MatchString)}, {"key", true, keyV}}
	if err := s.members(v); err != nil {
		return err
	}
	if k, _ := ParseKey(str(v, "key")); k == nil || k.Pub.Type() != sshsig.KeySKEd25519 {
		return invalid()
	}
	return nil
}

// ReadApprover is a manifest read approver.
type ReadApprover struct {
	ID, Subject string
	Key         *Key
}

// ReadApprovalWaived reports whether the root-signed manifest waives the second person of a T2 read (10.6.1,
// operator decision 2026-12-12: required by default, waivable by policy, stated in every verdict).
func (m *Manifest) ReadApprovalWaived() bool {
	v, ok := m.V.Get("read_approval_waived")
	return ok && v.Bool
}

// ReadApprovers returns the manifest's read approvers, in manifest order; none when the member is absent.
func (m *Manifest) ReadApprovers() []ReadApprover {
	a, ok := m.V.Get("read_approvers")
	if !ok {
		return nil
	}
	var out []ReadApprover
	for i := range a.Arr {
		k, _ := ParseKey(str(&a.Arr[i], "key"))
		out = append(out, ReadApprover{ID: str(&a.Arr[i], "id"), Subject: str(&a.Arr[i], "subject"), Key: k})
	}
	return out
}

func readApprovalSchema() schema {
	return schema{
		{"request_id", true, strV(jcss.DefaultStr, reTicketID.MatchString)},
		{"query", true, digestV()},
		{"reader", true, strV(jcss.DefaultStr, rePrinc.MatchString)},
		{"approver", true, idV()},
		{"time", true, timeV()},
	}
}

// ReadRef is what a read approval must match: the evidence_read record's members and its receipt's time.
type ReadRef struct {
	Fleet, RequestID, Query, Reader, Second string
	ReceiptTime, Skew                       int64
}

// VerifyReadApproval runs SPEC-formats 10.6.1 on a read approval envelope against the manifest in force at the
// record's time. It is called after the receipt's own checks.
func VerifyReadApproval(m *Manifest, blob []byte, ref ReadRef) error {
	if len(blob) > ReadApprovalEnvCap {
		return reason.New(reason.SizeExceeded)
	}
	env, err := envelope.Parse(blob, ReadApprovalCap)
	if err != nil {
		return err
	}
	if len(env.Entries) != 1 {
		return reason.New(reason.SizeExceeded)
	}
	var keys []ssh.PublicKey
	for _, ra := range m.ReadApprovers() {
		if ra.Key != nil {
			keys = append(keys, ra.Key.Pub)
		}
	}
	// User verification is always required of a read approver (10.6.1).
	if _, err := envelope.Classify(env, NSReadApproval, keys, sigOpts(func(ssh.PublicKey) bool { return true })); err != nil {
		return err
	}
	v, err := payloadSteps(env.Payload, NSReadApproval, ReadApprovalCap, readApprovalSchema())
	if err != nil {
		return err
	}
	signer := sigKey(env.Entries[0].Sig)
	var ra *ReadApprover
	for _, a := range m.ReadApprovers() {
		if a.ID == str(v, "approver") {
			a := a
			ra = &a
		}
	}
	// The signer must be the key of the entry the approval names, not merely some read approver's.
	if ra == nil || ra.Key == nil || signer == nil || string(ra.Key.Pub.Marshal()) != string(signer.Marshal()) {
		return reason.New(reason.SigKeyBinding)
	}
	if str(v, "fleet") != ref.Fleet {
		return reason.New(reason.WrongFleet)
	}
	if str(v, "request_id") != ref.RequestID || str(v, "query") != ref.Query || str(v, "reader") != ref.Reader ||
		str(v, "approver") != ref.Second {
		return reason.New(reason.ReceiptMismatch)
	}
	if ra.Subject == ref.Reader { // nobody approves their own read
		return reason.New(reason.ReadSecondApprover)
	}
	t := num(v, "time")
	if t > ref.ReceiptTime+ref.Skew {
		return reason.New(reason.NotYetValid)
	}
	if t < ref.ReceiptTime-ReadApprovalLead {
		return reason.New(reason.Expired)
	}
	return nil
}
