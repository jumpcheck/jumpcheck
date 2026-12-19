package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// judgeLeaf runs one leaf vector (generator readings 41, 42 and 45). The context's logs are replayed through the
// same Append, so a context the library refuses fails loudly instead of skewing the verdicts.
func judgeLeaf(dir, path string) string {
	v := parseFile(path)
	id, _ := v.Get("id")
	op, _ := v.Get("op")
	in64, _ := v.Get("input")
	in, _ := base64.StdEncoding.DecodeString(in64.Str)
	args, _ := v.Get("args")
	if op.Str == "produce" {
		get := func(n string) *jcss.Value { x, _ := args.Get(n); return x }
		dec := func(n string) []byte { b, _ := base64.StdEncoding.DecodeString(get(n).Str); return b }
		out64, _ := v.Get("output")
		want, _ := base64.StdEncoding.DecodeString(out64.Str)
		got := objects.ProduceLeaf(get("fleet").Str, get("log").Str, int64(get("epoch").Num), int64(get("idx").Num),
			dec("epoch_key"), dec("salt"), in)
		if !bytes.Equal(got, want) {
			return line(id.Str, nil, fmt.Errorf("producer: bytes differ"))
		}
		s := sha256.Sum256(got)
		return fmt.Sprintf(`{"id":"%s","output_digest":"sha256:%x","verdict":"accept"}`, id.Str, s[:])
	}
	ctxName, _ := v.Get("context")
	st := leafContext(dir, id.Str, ctxName.Str, args)
	switch op.Str {
	case "append":
		_, err := st.Append(in)
		return line(id.Str, nil, err)
	case "verify":
		pv, _ := args.Get("proof")
		h := func(s string) merkle.Hash {
			var out merkle.Hash
			b, _ := base64.StdEncoding.DecodeString(s)
			copy(out[:], b)
			return out
		}
		get := func(n string) *jcss.Value { x, _ := pv.Get(n); return x }
		p := objects.LeafProof{Index: uint64(get("index").Num), Size: uint64(get("size").Num),
			Root: h(get("root").Str), LeafHash: h(get("leaf_hash").Str)}
		for _, e := range get("path").Arr {
			p.Path = append(p.Path, h(e.Str))
		}
		return line(id.Str, nil, objects.VerifyLeafProof(in, p))
	}
	return line(id.Str, nil, fmt.Errorf("leaf: op %s not judged", op.Str))
}

// leafContext builds the verifier state of a leaf context: the manifest, the keystore and key files the vector's args
// name, the reader holders, and every context leaf replayed through Append.
func leafContext(dir, id, ctxName string, args *jcss.Value) *objects.LeafState {
	fs := loadState(dir, ctxName)
	man, err := fs.Stored()
	if err != nil {
		fail(fmt.Errorf("context %s: manifest: %v", ctxName, err))
	}
	st := &objects.LeafState{Fleet: fs.Fleet, Manifest: man, KeyFiles: map[string][]byte{}}
	if fs.Node.Bundle != nil {
		st.Nodes = map[string]*objects.FleetState{fs.Bundle.Node: fs}
	}
	if args != nil {
		if ks, ok := args.Get("keystore"); ok {
			keys := loadKeys(dir)
			for _, n := range ks.Arr {
				seed := sha256.Sum256([]byte(keys[n.Str].derivation))
				kem := hpke.DHKEM(ecdh.X25519())
				if strings.HasPrefix(keys[n.Str].line, "mlkem768x25519 ") { // J11
					kem = hpke.MLKEM768X25519()
				}
				priv, err := kem.NewPrivateKey(seed[:])
				if err != nil {
					fail(fmt.Errorf("%s: keystore %s: %v", id, n.Str, err))
				}
				st.Audit = priv
			}
		}
	}
	c := parseFile(filepath.Join(dir, "context", ctxName+".json"))
	if rd, ok := c.Get("readers"); ok {
		st.Readers = []*objects.Holder{}
		for _, e := range rd.Arr {
			b, _ := base64.StdEncoding.DecodeString(e.Str)
			h, err := objects.VerifyHolderKept(fs, b)
			if err != nil {
				fail(fmt.Errorf("context %s: reader holder: %v", ctxName, err))
			}
			st.Readers = append(st.Readers, h)
		}
	}
	if files, ok := c.Get("key_files"); ok {
		for i := range files.Arr {
			e := &files.Arr[i]
			lg, _ := e.Get("log")
			ep, _ := e.Get("epoch")
			fb, _ := e.Get("file")
			b, _ := base64.StdEncoding.DecodeString(fb.Str)
			st.KeyFiles[lg.Str+"/"+strconv.FormatInt(int64(ep.Num), 10)] = b
		}
	}
	if logs, ok := c.Get("logs"); ok {
		for i := range logs.Arr {
			ls, _ := logs.Arr[i].Get("leaves")
			for _, l := range ls.Arr {
				b, _ := base64.StdEncoding.DecodeString(l.Str)
				if _, err := st.Append(b); err != nil {
					fail(fmt.Errorf("context %s: leaf refused: %v (%s)", ctxName, err, b))
				}
			}
		}
	}
	return st
}

// judgeExport runs one export record vector (SPEC-formats 14): the context's logs are the held logs, its heads the
// cosigned sizes, and the input the OCSF record as a carrier delivers it.
func judgeExport(dir, path string) string {
	v := parseFile(path)
	id, _ := v.Get("id")
	in64, _ := v.Get("input")
	in, _ := base64.StdEncoding.DecodeString(in64.Str)
	ctxName, _ := v.Get("context")
	args, _ := v.Get("args")
	st := leafContext(dir, id.Str, ctxName.Str, args)
	c := parseFile(filepath.Join(dir, "context", ctxName.Str+".json"))
	if hs, ok := c.Get("heads"); ok {
		st.Heads = map[string]uint64{}
		for i := range hs.Arr {
			l, _ := hs.Arr[i].Get("log")
			n, _ := hs.Arr[i].Get("size")
			st.Heads[l.Str] = n.Num
		}
	}
	for log, lg := range st.Logs {
		if _, ok := st.Heads[log]; !ok && st.Heads != nil {
			fail(fmt.Errorf("context %s: no head for log %s (%d leaves)", ctxName.Str, log, len(lg.Leaves)))
		}
	}
	_, err := objects.VerifyExportRecord(st, in)
	return line(id.Str, nil, err)
}
