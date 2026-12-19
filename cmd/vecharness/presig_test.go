package main

import (
	"encoding/base64"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// TestPreSignatureBeforeECDSA (X6): the node runs objects.PreSignature in its pre-signature callback, before its SSH
// library verifies a P-256 user signature. Both variants without browser origin (no delegation extension; a node
// without a browser rule) are refused there, with a malformed body or a bad CA signature too; a browser-origin
// certificate, and every ECDSA edge case, passes it and is decided by the strict check of step 6.
func TestPreSignatureBeforeECDSA(t *testing.T) {
	dir := "../../spec/vectors"
	vecDir = dir
	try := func(id string) error {
		v := parseFile(dir + "/certificate/" + map[bool]string{true: "valid", false: "invalid"}[id[12:17] == "valid"] + "/" + id + ".json")
		c, _ := v.Get("context")
		in64, _ := v.Get("input")
		in, err := base64.StdEncoding.DecodeString(in64.Str)
		if err != nil {
			t.Fatal(err)
		}
		return objects.PreSignature(loadState(dir, c.Str), in)
	}
	for _, id := range []string{"certificate-invalid-p256-node-without-browser-rule",
		"certificate-invalid-p256-node-without-browser-rule-malformed", "certificate-invalid-p256-no-delegation",
		"certificate-invalid-p256-no-delegation-bad-ca-sig"} {
		if got := reason.Of(try(id)); got != reason.CertAlgOrigin {
			t.Errorf("%s: got %q, want cert_alg_origin before any ECDSA", id, got)
		}
	}
	for _, id := range []string{"certificate-valid-p256-browser-origin", "certificate-invalid-ecdsa-high-s",
		"certificate-invalid-ecdsa-r-zero", "certificate-invalid-ecdsa-mpint-missing-zero"} {
		if err := try(id); err != nil {
			t.Errorf("%s: refused before the signature: %v", id, err)
		}
	}
}
