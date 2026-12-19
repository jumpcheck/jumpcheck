package ceremony

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"golang.org/x/crypto/ssh"
)

// sigFiles returns the filed signatures of a payload: <file>.sig, <file>.sig.2, ... (the fleet directory layout),
// in numeric order. A missing number does not hide the ones after it (red team CT-16).
func sigFiles(file string) [][]byte {
	type sf struct {
		n    int
		path string
	}
	var fs []sf
	if _, err := os.Stat(file + ".sig"); err == nil {
		fs = append(fs, sf{1, file + ".sig"})
	}
	more, _ := filepath.Glob(file + ".sig.*")
	for _, m := range more {
		if n, err := strconv.Atoi(strings.TrimPrefix(m, file+".sig.")); err == nil && n > 1 {
			fs = append(fs, sf{n, m})
		}
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].n < fs[j].n })
	var out [][]byte
	for _, f := range fs {
		if a, err := os.ReadFile(f.path); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// Head is the state of the newest object of a chain.
type Head struct {
	Chain   string
	Serial  int
	Digest  string
	Signers []string // who signed, by name
	Done    bool     // verified by the node's rules, signatures included
	Waiting string   // what is missing, in words, when not done
}

// Status is the result of Collect: both chain heads and the verified fleet state.
type Status struct {
	Heads []Head
	State *objects.FleetState
	Notes []string // signatures that were filed or refused
}

// Collect files incoming signatures (<file>.<id>.sig) next to the chain heads, after checking each one against the
// keys that may sign it, then verifies both chains from the pinned genesis with the node's verifier, each object at
// its issue time. The newest object of a chain may still wait for signatures; anything older must verify.
func Collect(dir string, p *Plan) (*Status, error) {
	genesis, err := Genesis(dir)
	if err != nil {
		return nil, err
	}
	holders := Holders(dir, p)
	name := func(raw []byte) string {
		if h, ok := holders[string(raw)]; ok {
			return h
		}
		return "a key outside the plan"
	}
	st := &objects.FleetState{Genesis: genesis, Skew: 60}
	out := &Status{State: st}
	for _, chain := range []string{"manifests", "topologies"} {
		n, _ := chainHead(dir, chain)
		if n == 0 {
			continue
		}
		for s := 1; s <= n; s++ {
			file := filepath.Join(dir, chain, pad4(s)+".json")
			payload, err := os.ReadFile(file)
			if err != nil {
				return nil, err
			}
			if s == n {
				notes, err := fileIncoming(st, chain, file, payload, name)
				out.Notes = append(out.Notes, notes...)
				if err != nil {
					return nil, err
				}
			}
			h, err := verifyOne(st, chain, s, payload, sigFiles(file), name)
			if err != nil && s < n {
				return nil, fmt.Errorf("%s %d does not verify: %w", ChainKind(chain), s, err)
			}
			if err != nil {
				h.Waiting = err.Error()
			}
			if s == n {
				out.Heads = append(out.Heads, h)
			}
		}
	}
	return out, nil
}

// signersOf returns the raw keys among keys that signed payload under ns, from armored signature files, with each
// signer once. Signatures that fail are returned as errors in bad.
func signersOf(payload []byte, armored [][]byte, ns string, keys []*objects.Key, uv func(ssh.PublicKey) bool) (
	good [][]byte, bad []error) {
	good, _, bad = signersBlobs(payload, armored, ns, keys, uv)
	return good, bad
}

// signersBlobs is signersOf that also returns the decoded signatures that verified, one per signer: only those go
// into the envelope, so a junk or foreign signature file next to good ones cannot fail the object (red team CT-16).
func signersBlobs(payload []byte, armored [][]byte, ns string, keys []*objects.Key, uv func(ssh.PublicKey) bool) (
	good, blobs [][]byte, bad []error) {
	pubs := make([]ssh.PublicKey, len(keys))
	for i, k := range keys {
		pubs[i] = k.Pub
	}
	seen := map[string]bool{}
	for _, a := range armored {
		blob, err := sshsig.DecodeArmor(a)
		if err != nil {
			bad = append(bad, err)
			continue
		}
		k, err := sshsig.Verify(blob, payload, ns, pubs, sshsig.Options{UVRequired: uv})
		if err != nil {
			bad = append(bad, err)
			continue
		}
		raw, _ := sshsig.RawKey(k)
		if !seen[string(raw)] {
			seen[string(raw)] = true
			good = append(good, raw)
			blobs = append(blobs, blob)
		}
	}
	return good, blobs, bad
}

// maySign returns the keys that may sign the chain head, with the user-verification rule: for a manifest the stored
// roots and its own roots, for a topology the stored manifest's topology role.
func maySign(st *objects.FleetState, chain string, payload []byte) ([]*objects.Key, func(ssh.PublicKey) bool, error) {
	roleUV := func(roles ...*objects.Role) func(ssh.PublicKey) bool {
		return func(k ssh.PublicKey) bool {
			raw, _ := sshsig.RawKey(k)
			for _, r := range roles {
				if r.UV && r.Has(raw) {
					return true
				}
			}
			return false
		}
	}
	stored, err := st.Stored()
	if err != nil {
		return nil, nil, err
	}
	if chain == "topologies" {
		if stored == nil {
			return nil, nil, errors.New("no manifest verified yet")
		}
		r := stored.Role("topology")
		return r.Keys, roleUV(r), nil
	}
	own, err := objects.CheckManifestPayload(payload)
	if err != nil {
		return nil, nil, err
	}
	keys := append([]*objects.Key(nil), own.Role("root").Keys...)
	if stored == nil {
		return keys, roleUV(own.Role("root")), nil
	}
	keys = append(keys, stored.Role("root").Keys...)
	return keys, roleUV(own.Role("root"), stored.Role("root")), nil
}

// fileIncoming checks every <file>.<id>.sig and files the good ones as the next .sig.N.
func fileIncoming(st *objects.FleetState, chain, file string, payload []byte,
	name func([]byte) string) ([]string, error) {
	matches, _ := filepath.Glob(file + ".*.sig")
	sort.Strings(matches)
	if len(matches) == 0 {
		return nil, nil
	}
	ns := NSManifest
	if chain == "topologies" {
		ns = NSTopology
	}
	keys, uv, err := maySign(st, chain, payload)
	if err != nil {
		return nil, err
	}
	filed := sigFiles(file)
	have, _ := signersOf(payload, filed, ns, keys, uv)
	known := map[string]bool{}
	for _, r := range have {
		known[string(r)] = true
	}
	var notes []string
	next := len(filed) + 1
	for _, m := range matches {
		a, err := os.ReadFile(m)
		if err != nil {
			return notes, err
		}
		good, bad := signersOf(payload, [][]byte{a}, ns, keys, uv)
		switch {
		case len(bad) > 0:
			why := bad[0].Error()
			if reason.Of(bad[0]) == reason.SigNoPresence {
				why += ": the key was not touched, or this role needs the PIN (verify-required)"
			}
			if err := os.Rename(m, m+".refused"); err != nil {
				return notes, err
			}
			notes = append(notes, fmt.Sprintf("refused %s (%s); kept as %s.refused", filepath.Base(m), why,
				filepath.Base(m)))
		case known[string(good[0])]:
			os.Remove(m)
			notes = append(notes, fmt.Sprintf("%s: %s had signed already", filepath.Base(m), name(good[0])))
		default:
			dst := file + ".sig"
			if next > 1 {
				dst += "." + strconv.Itoa(next)
			}
			if err := os.Rename(m, dst); err != nil {
				return notes, err
			}
			known[string(good[0])] = true
			next++
			notes = append(notes, fmt.Sprintf("filed the signature of %s as %s", name(good[0]), filepath.Base(dst)))
		}
	}
	return notes, nil
}

// verifyOne verifies one chain object with the node's verifier at its issue time and appends it to the state. For a
// genesis it also demands, as a ceremony rule, that its own root threshold signed: the node pins the digest instead.
func verifyOne(st *objects.FleetState, chain string, serial int, payload []byte, armored [][]byte,
	name func([]byte) string) (Head, error) {
	h := Head{Chain: chain, Serial: serial, Digest: objects.Digest(payload)}
	ns := NSManifest
	if chain == "topologies" {
		ns = NSTopology
	}
	keys, uv, err := maySign(st, chain, payload)
	if err != nil {
		return h, err
	}
	good, blobs, _ := signersBlobs(payload, armored, ns, keys, uv)
	for _, r := range good {
		h.Signers = append(h.Signers, name(r))
	}
	sort.Strings(h.Signers)
	if len(blobs) == 0 {
		return h, errors.New("no valid signatures yet")
	}
	env := envelope.Encode(payload, blobs...)
	pv, err := jcss.Parse(payload, jcss.Options{MaxBytes: objects.BundleCap})
	if err != nil {
		return h, err
	}
	if iv, ok := pv.Get("issued"); ok {
		st.Now = int64(iv.Num)
	}
	if chain == "manifests" {
		if serial == 1 {
			own, _ := objects.CheckManifestPayload(payload)
			st.Fleet = own.Fleet
			if r := own.Role("root"); len(good) < r.K {
				return h, fmt.Errorf("%d of the %d root signatures the genesis ceremony needs", len(good), r.K)
			}
		}
		m, err := objects.VerifyManifest(st, env)
		if err != nil {
			return h, explain(err, len(good))
		}
		st.Manifests = append(st.Manifests, m.Payload)
	} else {
		t, err := objects.VerifyTopology(st, env)
		if err != nil {
			return h, explain(err, len(good))
		}
		st.Topologies = append(st.Topologies, t.Payload)
	}
	h.Done = true
	return h, nil
}

func explain(err error, n int) error {
	if reason.Of(err) == reason.SigThreshold {
		return fmt.Errorf("%d signatures so far, not enough (%w): for a root rotation, enough of the old and "+
			"enough of the new root holders must sign", n, err)
	}
	return err
}

// signedEnough reports whether a chain object verifies, signatures included. It runs Collect, so incoming
// signatures are filed on the way.
func signedEnough(dir, chain string, serial int) (bool, string) {
	p, err := LoadPlan(dir)
	if err != nil {
		return false, err.Error()
	}
	st, err := Collect(dir, p)
	if err != nil {
		return false, err.Error()
	}
	for _, h := range st.Heads {
		if h.Chain == chain && h.Serial == serial {
			if h.Done {
				return true, ""
			}
			return false, h.Waiting
		}
	}
	return false, "not found"
}

func decodeArmor(a []byte) ([]byte, error) { return sshsig.DecodeArmor(a) }

func encodeEnvelope(payload []byte, blobs [][]byte) []byte { return envelope.Encode(payload, blobs...) }
