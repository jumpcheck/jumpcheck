package vecgen

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
)

// extDom is the extension namespace of section 13. The domain is chosen after the name check (OD-7); until then the
// vectors use the literal placeholder, so the regeneration after the choice changes one constant.
const extDom = "EXTDOM"

type certExt struct {
	Name string
	Data []byte // the value; written as one SSH string inside the data field
	Flag bool   // a flag extension: empty data field
}

// certOpt is an OpenSSH user certificate (PROTOCOL.certkeys) with every field settable, so malformed certificates
// are built the same way as valid ones.
type certOpt struct {
	Type          string // default from the certified key
	Nonce         []byte // default 32 bytes derived from the serial
	Serial        uint64
	CertType      uint32 // default 1 (user)
	KeyID         string
	Principals    []string
	After, Before uint64
	Crit, Ext     []certExt
	Reserved      []byte
	Trailing      []byte
	BadCASig      bool
	KeyBody       []byte // replaces the certified key fields after the nonce (other key types, malformed keys)
	CABlob        []byte // replaces the signature key blob (the signature is still made by ca)
}

func extList(es []certExt) []byte {
	var w []byte
	for _, e := range es {
		w = sshString(w, []byte(e.Name))
		if e.Flag {
			w = sshString(w, nil)
		} else {
			w = sshString(w, sshString(nil, e.Data))
		}
	}
	return w
}

// certBlob builds the certificate of key k signed by the Ed25519 CA ca.
func certBlob(k, ca *Key, o certOpt) []byte {
	typ := o.Type
	if typ == "" {
		typ = "ssh-ed25519-cert-v01@openssh.com"
		if k.Kind == KindSK {
			typ = "sk-ssh-ed25519-cert-v01@openssh.com"
		}
	}
	nonce := o.Nonce
	if nonce == nil {
		s := sha256.Sum256(binary.BigEndian.AppendUint64([]byte("jumpcheck-test-nonce:"), o.Serial))
		nonce = s[:]
	}
	ct := o.CertType
	if ct == 0 {
		ct = 1
	}
	w := sshString(nil, []byte(typ))
	w = sshString(w, nonce)
	switch {
	case o.KeyBody != nil:
		w = append(w, o.KeyBody...)
	default:
		w = sshString(w, k.Pub)
		if k.Kind == KindSK {
			w = sshString(w, []byte(k.App))
		}
	}
	w = binary.BigEndian.AppendUint64(w, o.Serial)
	w = binary.BigEndian.AppendUint32(w, ct)
	w = sshString(w, []byte(o.KeyID))
	var pr []byte
	for _, p := range o.Principals {
		pr = sshString(pr, []byte(p))
	}
	w = sshString(w, pr)
	w = binary.BigEndian.AppendUint64(w, o.After)
	w = binary.BigEndian.AppendUint64(w, o.Before)
	w = sshString(w, extList(o.Crit))
	w = sshString(w, extList(o.Ext))
	w = sshString(w, o.Reserved)
	if o.CABlob != nil {
		w = sshString(w, o.CABlob)
	} else {
		w = sshString(w, ca.Blob())
	}
	sig := ed25519.Sign(ca.Priv, w)
	if o.BadCASig {
		sig[63] ^= 0x01
	}
	w = sshString(w, sshString(sshString(nil, []byte(KindEd)), sig))
	return append(w, o.Trailing...)
}

// userSig is the SSH publickey-auth signature (RFC 4252 section 7) by the certified key over the session id, the user
// name and the certificate. flags applies to sk keys (default user presence and verification).
func userSig(k *Key, sid []byte, user, alg string, cert []byte, flags *byte) []byte {
	d := sshString(nil, sid)
	d = append(d, 50)
	d = sshString(d, []byte(user))
	d = sshString(d, []byte("ssh-connection"))
	d = sshString(d, []byte("publickey"))
	d = append(d, 1)
	d = sshString(d, []byte(alg))
	d = sshString(d, cert)
	if k.Kind == KindSK {
		f := byte(0x05)
		if flags != nil {
			f = *flags
		}
		app := sha256.Sum256([]byte(k.App))
		dh := sha256.Sum256(d)
		msg := append(app[:], f)
		msg = binary.BigEndian.AppendUint32(msg, 1)
		msg = append(msg, dh[:]...)
		w := sshString(sshString(nil, []byte(KindSK)), ed25519.Sign(k.Priv, msg))
		w = append(w, f)
		return binary.BigEndian.AppendUint32(w, 1)
	}
	return sshString(sshString(nil, []byte(KindEd)), ed25519.Sign(k.Priv, d))
}
