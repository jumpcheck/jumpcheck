package apiserver

import (
	"net/http"
	"sort"
	"strconv"

	"github.com/jumpcheck/jumpcheck/formats/merkle"
)

// StoredLeaf, Inclusion and CheckpointJSON are the wire shapes of api/openapi.json.
type StoredLeaf struct {
	Log   string `json:"log"`
	Index uint64 `json:"index"`
	Bytes []byte `json:"bytes"`
}

type Inclusion struct {
	Index uint64   `json:"index"`
	Size  uint64   `json:"size"`
	Path  [][]byte `json:"path"`
}

type CheckpointJSON struct {
	Note []byte `json:"note"`
}

type logHead struct {
	Log        string         `json:"log"`
	Checkpoint CheckpointJSON `json:"checkpoint"`
}

// uintParam reads a canonical decimal query parameter. present is false when it is absent.
func uintParam(r *http.Request, name string) (v uint64, present bool, err error) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return 0, false, nil
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, true, strconv.ErrSyntax
	}
	v, err = strconv.ParseUint(s, 10, 53)
	return v, true, err
}

func limitParam(w http.ResponseWriter, r *http.Request) (int, bool) {
	n, ok, err := uintParam(r, "limit")
	switch {
	case err != nil || (ok && (n < 1 || n > maxLimit)):
		badRequest(w, "limit must be a whole number from 1 to 1024.")
		return 0, false
	case !ok:
		return defaultLimit, true
	}
	return int(n), true
}

func (s *Server) log(w http.ResponseWriter, r *http.Request, f *Fleet) *Log {
	name := r.PathValue("log")
	l := f.Logs[name]
	if !reID.MatchString(name) || l == nil {
		problem(w, http.StatusNotFound, "log-unknown", "No such log", "The fleet has no log named "+strconv.Quote(name)+".",
			"", "List the fleet's logs with GET logs.", "caller")
		return nil
	}
	return l
}

func hashes(p []merkle.Hash) [][]byte {
	out := make([][]byte, len(p))
	for i := range p {
		out[i] = p[i][:]
	}
	return out
}

func (s *Server) listLogs(w http.ResponseWriter, r *http.Request, f *Fleet) {
	names := make([]string, 0, len(f.Logs))
	for n, l := range f.Logs {
		if len(l.Checkpoints) > 0 {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	out := make([]logHead, 0, len(names))
	for _, n := range names {
		cps := f.Logs[n].Checkpoints
		out = append(out, logHead{Log: n, Checkpoint: CheckpointJSON{Note: cps[len(cps)-1].Note}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": out})
}

func (s *Server) listCheckpoints(w http.ResponseWriter, r *http.Request, f *Fleet) {
	l := s.log(w, r, f)
	if l == nil {
		return
	}
	from, _, err := uintParam(r, "from_size")
	if err != nil {
		badRequest(w, "from_size must be a whole number.")
		return
	}
	limit, ok := limitParam(w, r)
	if !ok {
		return
	}
	i := sort.Search(len(l.Checkpoints), func(i int) bool { return l.Checkpoints[i].Size >= from })
	out := []CheckpointJSON{}
	var next *uint64
	for ; i < len(l.Checkpoints); i++ {
		if len(out) == limit {
			n := l.Checkpoints[i].Size
			next = &n
			break
		}
		out = append(out, CheckpointJSON{Note: l.Checkpoints[i].Note})
	}
	writeJSON(w, http.StatusOK, map[string]any{"checkpoints": out, "next_from_size": next})
}

func (s *Server) getConsistency(w http.ResponseWriter, r *http.Request, f *Fleet) {
	l := s.log(w, r, f)
	if l == nil {
		return
	}
	from, ok1, err1 := uintParam(r, "from")
	to, ok2, err2 := uintParam(r, "to")
	if err1 != nil || err2 != nil || !ok1 || !ok2 || from > to || to > uint64(len(l.hashes)) {
		badRequest(w, "from and to are tree sizes with from <= to <= the log's stored size.")
		return
	}
	p, err := merkle.ConsistencyProof(l.hashes[:to], from)
	if err != nil {
		badRequest(w, "No consistency proof exists between these sizes.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"from": from, "to": to, "path": hashes(p)})
}

func (s *Server) getInclusion(w http.ResponseWriter, r *http.Request, f *Fleet) {
	l := s.log(w, r, f)
	if l == nil {
		return
	}
	idx, ok1, err1 := uintParam(r, "index")
	size, ok2, err2 := uintParam(r, "size")
	if err1 != nil || err2 != nil || !ok1 || !ok2 || idx >= size || size > uint64(len(l.hashes)) {
		badRequest(w, "index and size need index < size <= the log's stored size.")
		return
	}
	p, err := merkle.InclusionProof(l.hashes[:size], idx)
	if err != nil {
		badRequest(w, "No inclusion proof exists for this index and size.")
		return
	}
	writeJSON(w, http.StatusOK, Inclusion{Index: idx, Size: size, Path: hashes(p)})
}

func (s *Server) listLeaves(w http.ResponseWriter, r *http.Request, f *Fleet) {
	l := s.log(w, r, f)
	if l == nil {
		return
	}
	from, ok, err := uintParam(r, "from")
	to, hasTo, err2 := uintParam(r, "to")
	if err != nil || err2 != nil || !ok || (hasTo && to < from) {
		badRequest(w, "from is required; to, when given, is not below from.")
		return
	}
	limit, good := limitParam(w, r)
	if !good {
		return
	}
	n := uint64(len(l.Leaves))
	if !hasTo || to >= n {
		to = n - 1
		if n == 0 {
			to = 0
		}
	}
	out := []StoredLeaf{}
	var next *uint64
	for i := from; i < n && i <= to; i++ {
		if len(out) == limit {
			j := i
			next = &j
			break
		}
		out = append(out, StoredLeaf{Log: r.PathValue("log"), Index: i, Bytes: l.Leaves[i]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"leaves": out, "next_from": next})
}

func (s *Server) envelopeChain(w http.ResponseWriter, r *http.Request, chain [][]byte) {
	from, ok, err := uintParam(r, "from_serial")
	if err != nil || (ok && from < 1) {
		badRequest(w, "from_serial must be a whole number from 1.")
		return
	}
	if !ok {
		from = 1
	}
	limit, good := limitParam(w, r)
	if !good {
		return
	}
	out := [][]byte{}
	var next *uint64
	for i := from - 1; i < uint64(len(chain)); i++ {
		if len(out) == limit {
			n := i + 1
			next = &n
			break
		}
		out = append(out, chain[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"envelopes": out, "next_from_serial": next})
}

func (s *Server) listWitnesses(w http.ResponseWriter, r *http.Request, f *Fleet) {
	out := []map[string]any{}
	for _, wi := range f.Witnesses {
		lc := wi.LastCosigned
		if lc == nil {
			lc = map[string]WitnessHead{}
		}
		out = append(out, map[string]any{"vkey": wi.VKey, "last_cosigned": lc})
	}
	writeJSON(w, http.StatusOK, map[string]any{"witnesses": out})
}

func (s *Server) listHeartbeats(w http.ResponseWriter, r *http.Request, f *Fleet) {
	node := r.URL.Query().Get("node")
	if node != "" && !reID.MatchString(node) {
		badRequest(w, "node is a node id.")
		return
	}
	names := make([]string, 0, len(f.Heartbeats))
	for n := range f.Heartbeats {
		if node == "" || n == node {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	out := []map[string]any{}
	for _, n := range names {
		hb := f.Heartbeats[n]
		out = append(out, map[string]any{"node": n, "envelope": hb.Envelope, "received": hb.Received})
	}
	writeJSON(w, http.StatusOK, map[string]any{"heartbeats": out})
}
