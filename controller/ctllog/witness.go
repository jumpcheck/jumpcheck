package ctllog

import (
	"bytes"
	"context"
	"errors"
	"sort"

	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/witness"
)

// Witnessed is one checkpoint taken to the witnesses: the log, its size, whether it was published, what each
// witness did, and why it was not published.
type Witnessed struct {
	Log       string
	Size      uint64
	Published bool
	Outcomes  []witness.Outcome
	Err       error
}

// Witness takes the ctl log's head and every pending node and opener checkpoint above its last published head to the
// witnesses (H5), and publishes each one that comes back with the manifest's quorum. A log with nothing new is
// skipped. The ctl log goes first; the others follow in id order.
func (l *Ledger) Witness(ctx context.Context, c *witness.Collector) []Witnessed {
	var out []Witnessed
	if size := l.cfg.Fleet.Size(log); size > l.headSize(log) {
		note, err := l.Checkpoint()
		r := Witnessed{Log: log, Size: size, Err: err}
		if err == nil {
			var cosigned []byte
			cosigned, r.Outcomes = c.Collect(ctx, note, l.proof(log, size))
			if r.Err = l.Publish(cosigned); r.Err == nil {
				r.Published = true
			}
		}
		out = append(out, r)
	}
	f := l.cfg.Fleet
	f.RLock()
	pending := make(map[string][]byte, len(f.Pending))
	for k, v := range f.Pending {
		pending[k] = v
	}
	f.RUnlock()
	ids := make([]string, 0, len(pending))
	for id := range pending {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		note := pending[id]
		size, ok := noteSize(note)
		if !ok || size <= l.headSize(id) {
			continue
		}
		r := Witnessed{Log: id, Size: size}
		var cosigned []byte
		cosigned, r.Outcomes = c.Collect(ctx, note, l.proof(id, size))
		if r.Err = l.PublishLog(id, cosigned); r.Err == nil {
			r.Published = true
			f.Lock()
			if bytes.Equal(f.Pending[id], note) {
				delete(f.Pending, id)
			}
			f.Unlock()
		}
		out = append(out, r)
	}
	return out
}

func (l *Ledger) headSize(logID string) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h := l.heads[logID]; h != nil {
		return h.Size
	}
	return 0
}

// proof gives the consistency proof of a stored log from a witness's size to size.
func (l *Ledger) proof(logID string, size uint64) witness.Proof {
	return func(from uint64) ([]merkle.Hash, error) {
		_, hs, ok := l.cfg.Fleet.Head(logID, size)
		if !ok {
			return nil, errNoLog
		}
		return merkle.ConsistencyProof(hs, from)
	}
}

var errNoLog = errors.New("ctllog: the log is not stored to that size")
