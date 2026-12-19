// Package reason holds the flat reason-code registry of SPEC-formats.md section 16 and the error type that
// carries a code. Refusals carry the code, never free text. A test keeps this list equal to the spec table.
package reason

// Reason codes, in the order of the registry table.
const (
	EncInvalid              = "enc_invalid"
	EncNotCanonical         = "enc_not_canonical"
	EncDuplicateKey         = "enc_duplicate_key"
	EncTooDeep              = "enc_too_deep"
	SizeExceeded            = "size_exceeded"
	FieldMissing            = "field_missing"
	FieldInvalid            = "field_invalid"
	TypeMismatch            = "type_mismatch"
	VersionUnsupported      = "version_unsupported"
	UnknownCritical         = "unknown_critical"
	CritInvalid             = "crit_invalid"
	SigInvalid              = "sig_invalid"
	SigNamespace            = "sig_namespace"
	SigAlgorithm            = "sig_algorithm"
	SigKeyUnknown           = "sig_key_unknown"
	SigKeyBinding           = "sig_key_binding"
	SigThreshold            = "sig_threshold"
	SigNoPresence           = "sig_no_presence"
	WrongFleet              = "wrong_fleet"
	WrongNode               = "wrong_node"
	NotYetValid             = "not_yet_valid"
	Expired                 = "expired"
	LifetimeExceeded        = "lifetime_exceeded"
	ClockRegress            = "clock_regress"
	TimeUnsynced            = "time_unsynced"
	SerialRollback          = "serial_rollback"
	SerialConflict          = "serial_conflict"
	ManifestChain           = "manifest_chain"
	ManifestMismatch        = "manifest_mismatch"
	GenesisMismatch         = "genesis_mismatch"
	FleetIDMismatch         = "fleet_id_mismatch"
	VersionBelowMinimum     = "version_below_minimum"
	ResignPolicyChanged     = "resign_policy_changed"
	ApprovalMissing         = "approval_missing"
	ApprovalStale           = "approval_stale"
	ApprovalMismatch        = "approval_mismatch"
	ApprovalExpired         = "approval_expired"
	AcceptanceUnbound       = "acceptance_unbound"
	BundleExpired           = "bundle_expired"
	BundleStale             = "bundle_stale"
	ResetNonce              = "reset_nonce"
	ResetFloor              = "reset_floor"
	ResetPending            = "reset_pending"
	TimeresetKeyOnline      = "timereset_key_online"
	AuditUnavailable        = "audit_unavailable"
	LimitExceeded           = "limit_exceeded"
	SandboxUnavailable      = "sandbox_unavailable"
	IsolationBelowPolicy    = "isolation_below_policy"
	IpcViolation            = "ipc_violation"
	SidReplay               = "sid_replay"
	DenyListed              = "deny_listed"
	CertMalformed           = "cert_malformed"
	CertType                = "cert_type"
	CertKeyType             = "cert_key_type"
	CertAlgOrigin           = "cert_alg_origin"
	CertCaUnknown           = "cert_ca_unknown"
	CertExpired             = "cert_expired"
	CertPrincipals          = "cert_principals"
	CertCriticalOption      = "cert_critical_option"
	CertExtensionInvalid    = "cert_extension_invalid"
	TicketMissing           = "ticket_missing"
	TicketSegmentMissing    = "ticket_segment_missing"
	TicketChain             = "ticket_chain"
	TicketHolderMismatch    = "ticket_holder_mismatch"
	TicketPrincipalMismatch = "ticket_principal_mismatch"
	HolderUnregistered      = "holder_unregistered"
	ApprovalsInsufficient   = "approvals_insufficient"
	ApproverType            = "approver_type"
	ApprovalSelf            = "approval_self"
	ApprovalProofInvalid    = "approval_proof_invalid"
	PathTooLong             = "path_too_long"
	PathNotMember           = "path_not_member"
	PathPredecessor         = "path_predecessor"
	PathSuccessor           = "path_successor"
	RuleNoMatch             = "rule_no_match"
	ScopeMismatch           = "scope_mismatch"
	OriginRefused           = "origin_refused"
	TemplateMismatch        = "template_mismatch"
	TargetInvalid           = "target_invalid"
	AcceptanceMissing       = "acceptance_missing"
	EntryNodeNotAllowed     = "entry_node_not_allowed"
	PeerPrincipalUnmapped   = "peer_principal_unmapped"
	PeerCaStale             = "peer_ca_stale"
	DelegationMissing       = "delegation_missing"
	DelegationUnexpected    = "delegation_unexpected"
	DelegationHolder        = "delegation_holder"
	DelegationBinding       = "delegation_binding"
	WebauthnClientData      = "webauthn_client_data"
	WebauthnAuthData        = "webauthn_auth_data"
	WebauthnRp              = "webauthn_rp"
	BreakGlassScope         = "break_glass_scope"
	FrontScope              = "front_scope"
	HopProof                = "hop_proof"
	BreakGlassSpent         = "break_glass_spent"
	BreakGlassWindow        = "break_glass_window"
	HeartbeatReplay         = "heartbeat_replay"
	StateRollback           = "state_rollback"
	CheckpointFormat        = "checkpoint_format"
	CheckpointOrigin        = "checkpoint_origin"
	CheckpointInconsistent  = "checkpoint_inconsistent"
	LeafHashMismatch        = "leaf_hash_mismatch"
	LeafMissing             = "leaf_missing"
	LeafInvalid             = "leaf_invalid"
	LeafEvidenceInvalid     = "leaf_evidence_invalid"
	InclusionInvalid        = "inclusion_invalid"
	ExportMismatch          = "export_mismatch"
	AuditorBundleInvalid    = "auditor_bundle_invalid"
	ReadReasonMissing       = "read_reason_missing"
	ReadSecondApprover      = "read_second_approver"
	ReceiptMissing          = "receipt_missing"
	ReceiptMismatch         = "receipt_mismatch"
	ReceiptReplay           = "receipt_replay"
	ReceiptUnlogged         = "receipt_unlogged"
	AnswerInvalid           = "answer_invalid"
	AnswerMismatch          = "answer_mismatch"
	OpeningUnlogged         = "opening_unlogged"
	RequestReplay           = "request_replay"
	RequestMismatch         = "request_mismatch"
	QuorumBelowMajority     = "quorum_below_majority"
)

// All lists every registry code in table order: the refusal codes, then the warning classes of section 16.1.
var All = []string{
	EncInvalid,
	EncNotCanonical,
	EncDuplicateKey,
	EncTooDeep,
	SizeExceeded,
	FieldMissing,
	FieldInvalid,
	TypeMismatch,
	VersionUnsupported,
	UnknownCritical,
	CritInvalid,
	SigInvalid,
	SigNamespace,
	SigAlgorithm,
	SigKeyUnknown,
	SigKeyBinding,
	SigThreshold,
	SigNoPresence,
	WrongFleet,
	WrongNode,
	NotYetValid,
	Expired,
	LifetimeExceeded,
	ClockRegress,
	TimeUnsynced,
	SerialRollback,
	SerialConflict,
	ManifestChain,
	ManifestMismatch,
	GenesisMismatch,
	FleetIDMismatch,
	VersionBelowMinimum,
	ResignPolicyChanged,
	ApprovalMissing,
	ApprovalStale,
	ApprovalMismatch,
	ApprovalExpired,
	AcceptanceUnbound,
	BundleExpired,
	BundleStale,
	ResetNonce,
	ResetFloor,
	ResetPending,
	TimeresetKeyOnline,
	AuditUnavailable,
	LimitExceeded,
	SandboxUnavailable,
	IsolationBelowPolicy,
	IpcViolation,
	SidReplay,
	DenyListed,
	CertMalformed,
	CertType,
	CertKeyType,
	CertAlgOrigin,
	CertCaUnknown,
	CertExpired,
	CertPrincipals,
	CertCriticalOption,
	CertExtensionInvalid,
	TicketMissing,
	TicketSegmentMissing,
	TicketChain,
	TicketHolderMismatch,
	TicketPrincipalMismatch,
	HolderUnregistered,
	ApprovalsInsufficient,
	ApproverType,
	ApprovalSelf,
	ApprovalProofInvalid,
	PathTooLong,
	PathNotMember,
	PathPredecessor,
	PathSuccessor,
	RuleNoMatch,
	ScopeMismatch,
	OriginRefused,
	TemplateMismatch,
	TargetInvalid,
	AcceptanceMissing,
	EntryNodeNotAllowed,
	PeerPrincipalUnmapped,
	PeerCaStale,
	DelegationMissing,
	DelegationUnexpected,
	DelegationHolder,
	DelegationBinding,
	WebauthnClientData,
	WebauthnAuthData,
	WebauthnRp,
	BreakGlassScope,
	FrontScope,
	HopProof,
	BreakGlassSpent,
	BreakGlassWindow,
	HeartbeatReplay,
	StateRollback,
	CheckpointFormat,
	CheckpointOrigin,
	CheckpointInconsistent,
	LeafHashMismatch,
	LeafMissing,
	LeafInvalid,
	LeafEvidenceInvalid,
	InclusionInvalid,
	ExportMismatch,
	AuditorBundleInvalid,
	ReadReasonMissing,
	ReadSecondApprover,
	ReceiptMissing,
	ReceiptMismatch,
	ReceiptReplay,
	ReceiptUnlogged,
	AnswerInvalid,
	AnswerMismatch,
	OpeningUnlogged,
	RequestReplay,
	RequestMismatch,
	QuorumBelowMajority,
}

// Warnings lists the warning classes (section 16.1): codes that are reported beside a verdict and never refuse.
var Warnings = []string{QuorumBelowMajority}

// Error is a refusal: a registry code plus the byte offset where it was decided (-1 when not positional).
type Error struct {
	Code   string
	Offset int
	Origin string // where it was raised, only while Trace is on (the step audit); never part of a verdict
}

func (e *Error) Error() string {
	if e.Offset >= 0 {
		return e.Code + " at offset " + itoa(e.Offset)
	}
	return e.Code
}

// New returns a refusal with no position.
func New(code string) *Error { return &Error{Code: code, Offset: -1, Origin: origin()} }

// At returns a refusal at a byte offset.
func At(code string, off int) *Error { return &Error{Code: code, Offset: off, Origin: origin()} }

// Of returns the code of err, or "" when err is nil or not a refusal.
func Of(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for ; n > 0; n /= 10 {
		i--
		b[i] = byte('0' + n%10)
	}
	return string(b[i:])
}
