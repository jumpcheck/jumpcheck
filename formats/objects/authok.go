package objects

import "github.com/jumpcheck/jumpcheck/formats/jcss"

// NSAuthOK is the SSHSIG namespace of an auth_ok record's host_sig (N10, decision 2026-12-07): the node's host key
// signs the record itself, so a signed auth_ok exists only for a login the node admitted.
const NSAuthOK = "jumpcheck-auth-ok-v1"

// AuthOKSigned is what host_sig signs: the JCS-S encoding of the auth_ok record with the host_sig member left out.
func AuthOKSigned(rec jcss.Obj) ([]byte, error) {
	o := jcss.Obj{}
	for k, v := range rec {
		if k != "host_sig" {
			o[k] = v
		}
	}
	return jcss.Encode(o)
}
