package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// verifier judges one input of an object against the fleet state; accept, when non-nil on success, updates the
// state for the next step of a sequence.
type verifier func(st *objects.FleetState, op string, in []byte, args *jcss.Value) (warnings []string, accept func(), err error)

// verifiers lists the objects the harness judges besides encoding and sshsig.
var verifiers = map[string]verifier{
	"manifest": func(st *objects.FleetState, op string, in []byte, _ *jcss.Value) ([]string, func(), error) {
		m, err := objects.VerifyManifest(st, in)
		if err != nil {
			return nil, nil, err
		}
		return m.Warnings, func() {
			if s, _ := st.Stored(); s == nil || s.Serial != m.Serial {
				st.Manifests = append(st.Manifests, m.Payload)
			}
		}, nil
	},
}

// errNotYet marks an op the harness cannot judge yet (node runtime: auth, open, set_clock); such vectors are counted
// as skipped, never as agreeing.
var errNotYet = fmt.Errorf("op not judged yet")

func init() {
	verifiers["acceptance"] = func(st *objects.FleetState, op string, in []byte, args *jcss.Value) ([]string, func(), error) {
		if op == "auth" || op == "open" {
			return verifiers["certificate"](st, op, in, args)
		}
		if op != "load" {
			return nil, nil, errNotYet
		}
		a, err := objects.VerifyAcceptance(st, in, st.AcceptanceHW)
		if err != nil {
			return nil, nil, err
		}
		return nil, func() {
			if st.AcceptanceHW == nil {
				st.AcceptanceHW = map[string]objects.HighWater{}
			}
			st.AcceptanceHW[a.Key()] = objects.HighWater{Serial: a.Serial, Digest: objects.Digest(a.Payload)}
		}, nil
	}
	verifiers["holder"] = func(st *objects.FleetState, op string, in []byte, _ *jcss.Value) ([]string, func(), error) {
		_, err := objects.VerifyHolder(st, in)
		return nil, nil, err
	}
	verifiers["bundle"] = func(st *objects.FleetState, op string, in []byte, args *jcss.Value) ([]string, func(), error) {
		if op == "auth" || op == "open" || op == "set_clock" {
			return verifiers["certificate"](st, op, in, args)
		}
		if op != "load" && op != "verify" {
			return nil, nil, errNotYet
		}
		bc := st.Bundle
		if op == "verify" && args != nil {
			if pr, ok := args.Get("prior"); ok {
				env, err := base64.StdEncoding.DecodeString(pr.Str)
				if err != nil {
					fail(err)
				}
				bc.Prior = env
			}
		}
		b, err := objects.VerifyBundle(st, bc, in)
		if err != nil {
			return nil, nil, err
		}
		return nil, func() { st.Bundle.HighWater, st.Bundle.Approval = b.Serial, b.Approval }, nil
	}
	auth := func(st *objects.FleetState, op string, in []byte, args *jcss.Value) ([]string, func(), error) {
		switch op {
		case "auth":
			req := objects.AuthRequest{Cert: in}
			if args != nil {
				for _, m := range args.Obj {
					switch m.Name {
					case "sid":
						req.SID, _ = base64.StdEncoding.DecodeString(m.Val.Str)
					case "user_sig":
						req.UserSig, _ = base64.StdEncoding.DecodeString(m.Val.Str)
					case "source":
						req.Source = m.Val.Str
					case "user":
						req.User = m.Val.Str
					case "front":
						req.Front = m.Val.Bool
					case "hop":
						req.Hop, _ = base64.StdEncoding.DecodeString(m.Val.Str)
					case "nonce":
						req.Nonce, _ = base64.StdEncoding.DecodeString(m.Val.Str)
					}
				}
			}
			return nil, nil, objects.Auth(st, req)
		case "open":
			t, _ := args.Get("open_target")
			synced := true
			if s, ok := args.Get("synced"); ok {
				synced = s.Bool
			}
			return nil, nil, objects.Open(st, t.Str, synced)
		case "set_clock":
			synced := true
			if s, ok := args.Get("synced"); ok {
				synced = s.Bool
			}
			st.SetClock(synced)
			return nil, nil, nil
		}
		return nil, nil, errNotYet
	}
	verifiers["certificate"] = auth
	verifiers["access"] = func(_ *objects.FleetState, _ string, in []byte, _ *jcss.Value) ([]string, func(), error) {
		_, err := objects.VerifyAccess(in)
		return nil, nil, err
	}
	verifiers["delegation"] = auth // a delegation is judged where the node meets it: in the certificate (section 12.3)
	verifiers["ticket"] = auth
	verifiers["topology"] = func(st *objects.FleetState, op string, in []byte, _ *jcss.Value) ([]string, func(), error) {
		tp, err := objects.VerifyTopology(st, in)
		if err != nil {
			return nil, nil, err
		}
		return nil, func() {
			if s, _ := st.StoredTopology(); s == nil || s.Serial != tp.Serial {
				st.Topologies = append(st.Topologies, tp.Payload)
			}
		}, nil
	}
}

// notYet counts, per object, the vectors whose op the harness cannot judge yet.
var notYet = map[string]int{}

// heads keeps each vector's last cosigned heads across its sequence steps (one FleetState per vector).
var heads = map[*objects.FleetState]objects.Heads{}

func init() {
	verifiers["receipt"] = func(st *objects.FleetState, op string, in []byte, args *jcss.Value) ([]string, func(), error) {
		rs := receiptStates[st]
		if rs == nil {
			rs = receiptState(st, rawCtx[st])
			receiptStates[st] = rs
		}
		if op == "check_receipts" {
			return nil, nil, checkReceipts(st, rs, in, args)
		}
		rs.Now = st.Now
		r, err := objects.VerifyReceipt(rs, in)
		if err != nil {
			return nil, nil, err
		}
		return nil, func() { rs.Receipts[r.Offer.RequestID] = true }, nil
	}
	verifiers["checkpoint"] = func(st *objects.FleetState, op string, in []byte, args *jcss.Value) ([]string, func(), error) {
		h := heads[st]
		if h == nil {
			h = objects.Heads{}
			heads[st] = h
		}
		var proof []merkle.Hash
		if args != nil {
			if p, ok := args.Get("proof"); ok {
				for _, e := range p.Arr {
					var x merkle.Hash
					b, _ := base64.StdEncoding.DecodeString(e.Str)
					copy(x[:], b)
					proof = append(proof, x)
				}
			}
		}
		cp, w, err := objects.VerifyCheckpoint(st, h, in, proof)
		if err != nil {
			return nil, nil, err
		}
		return w, func() { h.Accept(cp) }, nil
	}
}

// testKey is one entry of keys/keys.json.
type testKey struct {
	line, derivation string
}

func loadKeys(dir string) map[string]testKey {
	v := parseFile(filepath.Join(dir, "keys", "keys.json"))
	ks, _ := v.Get("keys")
	out := map[string]testKey{}
	for i := range ks.Arr {
		e := &ks.Arr[i]
		n, _ := e.Get("name")
		k, _ := e.Get("key")
		d, _ := e.Get("derivation")
		tk := testKey{line: k.Str}
		if d != nil {
			tk.derivation = d.Str
		}
		out[n.Str] = tk
	}
	return out
}

func parseFile(path string) *jcss.Value {
	raw, err := os.ReadFile(path)
	if err != nil {
		fail(err)
	}
	v, err := jcss.Parse(raw, jcss.Options{MaxBytes: 1 << 23})
	if err != nil {
		fail(fmt.Errorf("%s: %v", path, err))
	}
	return v
}

// loadState builds the fleet state of a context file.
func loadState(dir, name string) *objects.FleetState {
	c := parseFile(filepath.Join(dir, "context", name+".json"))
	st := &objects.FleetState{}
	rawCtx[st] = c
	var acc [][]byte
	var bundleEnv []byte
	var floor int64
	st.Node.SIDs, st.Node.Spent = map[string]bool{}, map[string]bool{}
	defer func() {
		if bundleEnv != nil {
			b, err := objects.VerifyBundle(st, st.Bundle, bundleEnv)
			if err != nil {
				fail(fmt.Errorf("context %s: bundle: %v", name, err))
			}
			st.ApplyBundle(b)
		}
		if floor != 0 {
			st.Node.Floor = floor
		}
		// Acceptances in force come through the acceptance verifier, so a broken context fails loudly.
		for _, b := range acc {
			a, err := objects.VerifyAcceptance(st, b, nil)
			if err != nil {
				fail(fmt.Errorf("context %s: acceptance: %v", name, err))
			}
			st.Acceptances = append(st.Acceptances, a)
		}
	}()
	for _, m := range c.Obj {
		switch m.Name {
		case "fleet":
			st.Fleet = m.Val.Str
		case "genesis":
			st.Genesis = m.Val.Str
		case "now":
			st.Now = int64(m.Val.Num)
		case "skew_s":
			st.Skew = int64(m.Val.Num)
		case "node":
			st.Bundle.Node = m.Val.Str
		case "version":
			st.Bundle.Version = m.Val.Str
		case "bundle_high_water":
			st.Bundle.HighWater = m.Val.Num
		case "reset_nonce":
			st.Node.ResetNonce, _ = base64.StdEncoding.DecodeString(m.Val.Str)
		case "build_time":
			st.Node.BuildTime = int64(m.Val.Num)
		case "floor": // the persisted floor, set after the context bundle is applied
			floor = int64(m.Val.Num)
		case "bundle":
			bundleEnv, _ = base64.StdEncoding.DecodeString(m.Val.Str)
		case "acceptances":
			for _, e := range m.Val.Arr {
				b, _ := base64.StdEncoding.DecodeString(e.Str)
				acc = append(acc, b)
			}
		case "manifests", "topologies":
			for _, e := range m.Val.Arr {
				b, err := base64.StdEncoding.DecodeString(e.Str)
				if err != nil {
					fail(fmt.Errorf("context %s: %v", name, err))
				}
				if m.Name == "manifests" {
					st.Manifests = append(st.Manifests, b)
				} else {
					st.Topologies = append(st.Topologies, b)
				}
			}
		}
	}
	return st
}

func line(id string, warnings []string, err error) string {
	if err == nil {
		if len(warnings) == 0 {
			return fmt.Sprintf(`{"id":"%s","verdict":"accept"}`, id)
		}
		w := append([]string(nil), warnings...)
		sort.Strings(w)
		return fmt.Sprintf(`{"id":"%s","verdict":"accept","warnings":["%s"]}`, id, strings.Join(w, `","`))
	}
	code := "internal"
	if e, ok := err.(*reason.Error); ok {
		code = e.Code
		origins[id] = code + "\t" + e.Origin
	}
	return fmt.Sprintf(`{"id":"%s","reason":"%s","verdict":"refuse"}`, id, code)
}

// judgeObject runs one vector file of an object through its verifier: one line, or one per sequence step.
func judgeObject(dir, obj, path string) []string {
	vecDir = dir
	v := parseFile(path)
	id, _ := v.Get("id")
	if op, _ := v.Get("op"); op != nil && op.Str == "produce" {
		return []string{produce(dir, id.Str, v)}
	}
	var st *objects.FleetState
	if c, ok := v.Get("context"); ok {
		st = loadState(dir, c.Str)
	} else {
		st = &objects.FleetState{}
	}
	if now, ok := v.Get("now"); ok {
		st.Now = int64(now.Num)
	}
	args, _ := v.Get("args")
	if args != nil {
		if ks, ok := args.Get("keystore"); ok {
			keys := loadKeys(dir)
			for _, n := range ks.Arr {
				pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keys[n.Str].line))
				if err != nil {
					fail(fmt.Errorf("%s: keystore key %s: %v", id.Str, n.Str, err))
				}
				st.Keystore = append(st.Keystore, pk)
			}
		}
	}
	run := func(step *jcss.Value) ([]string, error) {
		op, _ := step.Get("op")
		in64, _ := step.Get("input")
		in, err := base64.StdEncoding.DecodeString(in64.Str)
		if err != nil {
			fail(fmt.Errorf("%s: input: %v", id.Str, err))
		}
		opName := ""
		if op != nil {
			opName = op.Str
		}
		stepArgs := args
		if a, ok := step.Get("args"); ok {
			stepArgs = a
		}
		if n, ok := step.Get("now"); ok {
			st.Now = int64(n.Num)
		}
		if opName == "apply" { // a bundle applied to the node, whatever the vector's object
			b, err := objects.VerifyBundle(st, st.Bundle, in)
			if err != nil {
				return nil, err
			}
			st.ApplyBundle(b)
			return nil, nil
		}
		w, accept, err := verifiers[obj](st, opName, in, stepArgs)
		if err == nil && accept != nil {
			accept()
		}
		return w, err
	}
	if steps, ok := v.Get("steps"); ok {
		var out []string
		for i := range steps.Arr {
			w, err := run(&steps.Arr[i])
			if err == errNotYet {
				notYet[obj]++
				return nil
			}
			out = append(out, line(fmt.Sprintf("%s.%d", id.Str, i+1), w, err))
		}
		return out
	}
	w, err := run(v)
	if err == errNotYet {
		notYet[obj]++
		return nil
	}
	return []string{line(id.Str, w, err)}
}

// produce signs the vector's payload with the named test key and checks the bytes against the vector's output.
func produce(dir, id string, v *jcss.Value) string {
	in64, _ := v.Get("input")
	out64, _ := v.Get("output")
	args, _ := v.Get("args")
	kn, _ := args.Get("key")
	payload, _ := base64.StdEncoding.DecodeString(in64.Str)
	want, _ := base64.StdEncoding.DecodeString(out64.Str)
	obj, _ := v.Get("object")
	tk := loadKeys(dir)[kn.Str]
	seed := sha256.Sum256([]byte(tk.derivation))
	priv := ed25519.NewKeyFromSeed(seed[:])
	ns := "jumpcheck-" + obj.Str + "-v1"
	var blob []byte
	var err error
	switch {
	case strings.HasPrefix(tk.line, sshsig.KeyEd25519+" "):
		blob, err = sshsig.Sign(priv, ns, payload)
	case strings.HasPrefix(tk.line, sshsig.KeySKEd25519+" "):
		// The software authenticator of section 17.5: presence and verification (0x05), counter 1.
		pk, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(tk.line))
		if perr != nil {
			return line(id, nil, perr)
		}
		k, _ := objects.ParseKey(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))))
		if k == nil {
			return line(id, nil, fmt.Errorf("producer: key %s", kn.Str))
		}
		blob, err = sshsig.SignSK(priv, k.App, 0x05, 1, ns, payload)
	default:
		return line(id, nil, fmt.Errorf("producer: key type of %s", kn.Str))
	}
	if err != nil {
		return line(id, nil, err)
	}
	got := envelope.Encode(payload, blob)
	if !bytes.Equal(got, want) {
		return line(id, nil, fmt.Errorf("producer output differs"))
	}
	return fmt.Sprintf(`{"id":"%s","output_digest":"%s","verdict":"accept"}`, id, objects.Digest(got))
}
