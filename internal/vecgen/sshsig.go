package vecgen

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"strings"
)

// SigOpt changes one part of an SSHSIG blob from the well-formed default. The zero value gives a valid blob with
// hash sha512, version 1, empty reserved field and, for sk keys, the user-presence flag and counter 1.
type SigOpt struct {
	Hash     string // default sha512; also the hash really used, unless HashName overrides the written name
	HashName string // the name written in the blob, when it must differ from the hash used ("SHA512")
	Magic    string // default "SSHSIG"
	Version  uint32 // default 1
	Reserved []byte
	Flags    *byte  // sk keys; default user presence only
	Format   string // signature format written; default the key's type
	Trailing []byte // bytes appended after the blob
	PubTrail []byte // bytes appended inside the public-key string
}

// signedData is the PROTOCOL.sshsig message: magic, namespace, reserved, hash name, H(message).
func signedData(ns, hash string, reserved, msg []byte) []byte {
	var sum []byte
	if hash == "sha256" {
		s := sha256.Sum256(msg)
		sum = s[:]
	} else {
		s := sha512.Sum512(msg)
		sum = s[:]
	}
	w := []byte("SSHSIG")
	w = sshString(w, []byte(ns))
	w = sshString(w, reserved)
	w = sshString(w, []byte(hash))
	return sshString(w, sum)
}

// SSHSig signs data in namespace ns with an Ed25519 or software sk key and returns the binary blob.
func SSHSig(k *Key, ns string, data []byte, o SigOpt) []byte {
	hash := o.Hash
	if hash == "" {
		hash = "sha512"
	}
	name := o.HashName
	if name == "" {
		name = hash
	}
	sd := signedData(ns, hash, o.Reserved, data)
	var wire []byte
	format := o.Format
	if format == "" {
		format = k.Kind
	}
	switch k.Kind {
	case KindEd:
		wire = sshString(sshString(nil, []byte(format)), ed25519.Sign(k.Priv, sd))
	case KindSK:
		flags := byte(0x01)
		if o.Flags != nil {
			flags = *o.Flags
		}
		app := sha256.Sum256([]byte(k.App))
		dh := sha256.Sum256(sd)
		msg := append(app[:], flags)
		msg = binary.BigEndian.AppendUint32(msg, 1)
		msg = append(msg, dh[:]...)
		wire = sshString(sshString(nil, []byte(format)), ed25519.Sign(k.Priv, msg))
		wire = append(wire, flags)
		wire = binary.BigEndian.AppendUint32(wire, 1)
	default:
		// RSA and P-256: never verified, refused by key type first. A well-framed signature of the right format
		// with deterministic filler bytes keeps the blob parseable.
		filler := sha512.Sum512([]byte("vecgen-filler:" + k.Name + ":" + ns))
		if format == "" || format == k.Kind {
			if k.Kind == KindRSA {
				format = "rsa-sha2-512"
			}
		}
		var body []byte
		if k.Kind == KindP {
			body = sshMpint(nil, bigFrom(filler[:32]))
			body = sshMpint(body, bigFrom(filler[32:]))
		} else {
			for len(body) < 128 {
				body = append(body, filler[:]...)
			}
			body = body[:128]
		}
		wire = sshString(sshString(nil, []byte(format)), body)
	}
	return frame(o, k.Blob(), ns, name, wire)
}

// frame assembles the blob around a public key and a signature wire.
func frame(o SigOpt, pub []byte, ns, hashName string, wire []byte) []byte {
	magic := o.Magic
	if magic == "" {
		magic = "SSHSIG"
	}
	ver := o.Version
	if ver == 0 {
		ver = 1
	}
	w := []byte(magic)
	w = binary.BigEndian.AppendUint32(w, ver)
	w = sshString(w, append(append([]byte(nil), pub...), o.PubTrail...))
	w = sshString(w, []byte(ns))
	w = sshString(w, o.Reserved)
	w = sshString(w, []byte(hashName))
	w = sshString(w, wire)
	return append(w, o.Trailing...)
}

// rawEdSig frames an Ed25519 signature given as raw public key and R || S bytes (edge cases).
func rawEdSig(pub32, sig64 []byte, ns string) []byte {
	pub := sshString(sshString(nil, []byte(KindEd)), pub32)
	wire := sshString(sshString(nil, []byte(KindEd)), sig64)
	return frame(SigOpt{}, pub, ns, "sha512", wire)
}

// Armor is the standalone .sig form: header, base64 lines of 70 characters (as ssh-keygen writes), footer, each
// line ended by LF.
func Armor(blob []byte) []byte {
	s := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(s) > 70 {
		b.WriteString(s[:70] + "\n")
		s = s[70:]
	}
	b.WriteString(s + "\n-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}

// Envelope is the in-transit form of section 1.2 with sshsig entries.
func Envelope(payload []byte, sigs ...[]byte) []byte {
	entries := make([]any, len(sigs))
	for i, s := range sigs {
		entries[i] = Obj{"sig": B64(s), "t": "sshsig"}
	}
	return Enc(Obj{"payload": B64(payload), "sigs": entries})
}
