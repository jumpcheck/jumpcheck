package vecgen

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Vector is one entry of section 17.2 plus its expected verdict (section 17.3).
type Vector struct {
	Object  string
	Class   string // valid, invalid, sequence, produce
	Slug    string
	Desc    string
	Context string
	Now     int64
	Input   []byte
	Op      string
	Args    Obj
	Output  []byte
	Cases   []string

	Reason   string // empty: accept
	Offset   int    // encoding vectors: offset of the offending byte; -1 when not positional
	Warnings []string

	Steps []Step // sequence vectors: 2 to 16 steps, state carried from step to step
}

// Step is one step of a sequence vector, with its expected verdict.
type Step struct {
	Op       string
	Input    []byte
	Args     Obj
	Now      int64
	Reason   string
	Warnings []string
}

// ID is `<object>-<class>-<slug>`.
func (v *Vector) ID() string { return v.Object + "-" + v.Class + "-" + v.Slug }

// Gen collects vectors, contexts, keys and the open questions found while generating.
type Gen struct {
	kr        *keyring
	vecs      []*Vector
	contexts  map[string]Obj
	questions []string
	gaps      map[string][]string // object -> minimum vectors not generated yet

	fleetA, fleetB *fleet // the two test fleets every object builds on

	authLeaf *authLeaf // a valid authentication on node-1, for the auth_ok leaves

	waiveReadApproval bool // demo only: manifest 2 waives the second person of a T2 read
	demoBastion       bool // demo only: topology 1 lists the bastion adapter bst-ovh (J13)
}

func newGen() *Gen {
	return &Gen{kr: newKeyring(), contexts: map[string]Obj{}, gaps: map[string][]string{}}
}

func (g *Gen) add(v *Vector) {
	if v.Op == "" {
		v.Op = "verify"
	}
	if v.Object != "encoding" || v.Reason == "" {
		v.Offset = -1 // only refused encoding vectors carry an offset (section 17.3)
	}
	if len(v.Desc) > 128 {
		panic("vecgen: desc over 128: " + v.ID())
	}
	for _, o := range g.vecs {
		if o.ID() == v.ID() {
			panic("vecgen: duplicate id " + v.ID())
		}
	}
	g.vecs = append(g.vecs, v)
}

// question records an ambiguity in the spec and the reading the generator chose; it lands in COVERAGE.md.
func (g *Gen) question(q string) { g.questions = append(g.questions, q) }

// gap records a minimum vector of section 17.4 that this generator does not emit yet.
func (g *Gen) gap(object string, items ...string) { g.gaps[object] = append(g.gaps[object], items...) }

func (g *Gen) context(name string, o Obj) {
	o["typ"] = "jumpcheck-vector-context-v1"
	o["name"] = name
	g.contexts[name] = o
}

func (v *Vector) file() []byte {
	o := Obj{"id": v.ID(), "object": v.Object, "desc": v.Desc}
	if v.Steps == nil {
		o["op"] = v.Op
		o["input"] = B64(v.Input)
	} else {
		var steps []any
		for _, s := range v.Steps {
			so := Obj{"op": s.Op, "input": B64(s.Input)}
			if s.Args != nil {
				so["args"] = s.Args
			}
			if s.Now != 0 {
				so["now"] = s.Now
			}
			steps = append(steps, so)
		}
		o["steps"] = steps
	}
	if v.Context != "" {
		o["context"] = v.Context
	}
	if v.Now != 0 {
		o["now"] = v.Now
	}
	if v.Args != nil {
		o["args"] = v.Args
	}
	if v.Output != nil {
		o["output"] = B64(v.Output)
	}
	if len(v.Cases) > 0 {
		o["cases"] = set(v.Cases...)
	}
	return Enc(o)
}

// expectedLines is one line for a vector, or one per step (`<id>.<n>`) for a sequence vector.
func (v *Vector) expectedLines() []byte {
	if v.Steps == nil {
		return append(v.expected(), '\n')
	}
	var out []byte
	for i, s := range v.Steps {
		o := Obj{"id": v.ID() + "." + itoa(i+1), "verdict": "accept"}
		if s.Reason != "" {
			o["verdict"] = "refuse"
			o["reason"] = s.Reason
		}
		if len(s.Warnings) > 0 {
			o["warnings"] = set(s.Warnings...)
		}
		out = append(append(out, Enc(o)...), '\n')
	}
	return out
}

func (v *Vector) expected() []byte {
	o := Obj{"id": v.ID(), "verdict": "accept"}
	if v.Reason != "" {
		o["verdict"] = "refuse"
		o["reason"] = v.Reason
		if v.Offset >= 0 {
			o["offset"] = v.Offset
		}
	}
	if v.Output != nil {
		s := sha256.Sum256(v.Output)
		o["output_digest"] = "sha256:" + hex.EncodeToString(s[:])
	}
	if len(v.Warnings) > 0 {
		o["warnings"] = set(v.Warnings...)
	}
	return Enc(o)
}

// Objects are the directories of section 17.1, in its order.
var Objects = []string{"manifest", "topology", "bundle", "ticket", "acceptance", "holder", "heartbeat", "timereset",
	"leaf", "receipt", "answer", "opener", "checkpoint", "delegation", "certificate", "export", "access", "encoding", "sshsig"}

// write renders the whole tree under dir. Generated paths are removed first; nothing else in dir is touched.
func (g *Gen) write(dir string) error {
	for _, o := range Objects {
		if err := os.RemoveAll(filepath.Join(dir, o)); err != nil {
			return err
		}
	}
	for _, p := range []string{"keys", "context"} {
		if err := os.RemoveAll(filepath.Join(dir, p)); err != nil {
			return err
		}
	}
	sort.Slice(g.vecs, func(i, j int) bool { return g.vecs[i].ID() < g.vecs[j].ID() })
	var exp []byte
	for _, v := range g.vecs {
		if err := writeFile(filepath.Join(dir, v.Object, v.Class, v.ID()+".json"), v.file()); err != nil {
			return err
		}
		exp = append(exp, v.expectedLines()...)
	}
	if err := writeFile(filepath.Join(dir, "expected.jsonl"), exp); err != nil {
		return err
	}
	for name, c := range g.contexts {
		if err := writeFile(filepath.Join(dir, "context", name+".json"), Enc(c)); err != nil {
			return err
		}
	}
	if err := writeFile(filepath.Join(dir, "keys", "keys.json"), g.keysJSON()); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "COVERAGE.md"), g.coverage())
}

func (g *Gen) keysJSON() []byte {
	names := make([]string, 0, len(g.kr.keys))
	for n := range g.kr.keys {
		names = append(names, n)
	}
	sort.Strings(names)
	var list []any
	for _, n := range names {
		k := g.kr.keys[n]
		e := Obj{"name": k.Name, "role": k.Role, "key": k.Line(), "fp": k.FP(), "derivation": k.Label}
		list = append(list, e)
	}
	return Enc(Obj{"typ": "jumpcheck-vector-keys-v1", "keys": list})
}

func (g *Gen) coverage() []byte {
	count := map[string]map[string]int{}
	for _, v := range g.vecs {
		if count[v.Object] == nil {
			count[v.Object] = map[string]int{}
		}
		count[v.Object][v.Class]++
	}
	var b strings.Builder
	b.WriteString("# Vector coverage (generated by cmd/vecgen; do not edit)\n\n")
	b.WriteString("| Object | valid | invalid | sequence | produce | Not generated yet |\n|---|---|---|---|---|---|\n")
	for _, o := range Objects {
		c := count[o]
		gaps := "-"
		if len(g.gaps[o]) > 0 {
			gaps = strings.Join(g.gaps[o], "; ")
		}
		if c == nil && len(g.gaps[o]) == 0 {
			gaps = "everything (object not started)"
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %s |\n", o, c["valid"], c["invalid"], c["sequence"], c["produce"], gaps)
	}
	fmt.Fprintf(&b, "\nTotal: %d vectors.\n\n## Generator readings (1 to 37 are in SPEC-formats as VQ1 to VQ37, 38 to 40 in draft 5 section 17.5; a later entry is open until the next draft)\n\n", len(g.vecs))
	for i, q := range g.questions {
		fmt.Fprintf(&b, "%d. %s\n", i+1, q)
	}
	return []byte(b.String())
}

func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func bigFrom(b []byte) *big.Int { return new(big.Int).SetBytes(b) }
