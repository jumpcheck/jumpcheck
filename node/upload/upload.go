// Package upload sends a node's log to the controller (SPEC-formats 8, J9). The node dials out, as for its
// heartbeat; each batch carries the node's checkpoint at its end, which is what the controller checks it against.
// The upload resumes from the size the controller holds, so after an outage nothing is skipped and nothing that
// was acknowledged is sent again (L1).
package upload

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
)

// ErrBehind: the controller holds more leaves than this log. The log lost leaves the controller (and its witnesses)
// already hold; the node does not upload over that, and the operator is alerted (counter upload_behind).
var ErrBehind = errors.New("upload: the controller holds more leaves than this log: leaves were lost on this node")

// ErrRefused: the controller refused the batch as not acceptable (400), not signed by this log's key (403), or not
// an extension of what it holds (422). Sending it again would change nothing; the upload stops until the node is
// looked at (counter upload_refused). Every other failure is retried.
var ErrRefused = errors.New("upload: refused by the controller")

// Uploader sends one log.
type Uploader struct {
	URL       string // https://<controller>/node/v1/fleets/<fleet>/logs/<node>/leaves
	Log       *nodelog.Log
	Client    *http.Client // nil: a client with a 30 s timeout
	MaxLeaves int          // per batch; 0: 1024
	MaxBytes  int64        // of leaves per batch, before base64; 0: 2.5 MiB (the body cap is 4 MiB)
	// Count, when set, counts upload_behind and upload_refused in the node's heartbeat counters.
	Count func(name string)
	acked atomic.Uint64
	known atomic.Bool // acked was learned from the controller since this start
}

// Acked is the size the controller last acknowledged (the heartbeat's spool.evidence_from).
func (u *Uploader) Acked() uint64 { return u.acked.Load() }

// Spool is the heartbeat's spool: the acknowledged size and the bytes of leaves above it.
func (u *Uploader) Spool() (uint64, uint64) {
	from := u.acked.Load()
	return from, u.Log.SpoolBytes(from)
}

type reply struct {
	Size     *uint64 `json:"size"`
	Code     string  `json:"code"`
	LastSize *uint64 `json:"last_size"`
	Detail   string  `json:"detail"`
}

// Once sends every leaf above the acknowledged size, batch by batch, and returns how many were acknowledged. After
// a start it first sends only the last leaf: the controller stores it or answers with the size it holds, so leaves
// it already acknowledged are not sent again.
func (u *Uploader) Once(ctx context.Context) (int, error) {
	maxLeaves, maxBytes := u.MaxLeaves, u.MaxBytes
	if maxLeaves <= 0 || maxLeaves > objects.UploadMaxLeaves {
		maxLeaves = objects.UploadMaxLeaves
	}
	if maxBytes <= 0 {
		maxBytes = 5 << 19
	}
	sent := 0
	for resends := 0; ; {
		size := u.Log.Size()
		from, n := u.acked.Load(), maxLeaves
		if !u.known.Load() && size > 0 {
			from, n = size-1, 1 // the probe
		}
		if from > size {
			return sent, u.stop(ErrBehind)
		}
		in, count, err := u.batch(from, n, maxBytes)
		if err != nil || count == 0 {
			return sent, err
		}
		status, rep, err := u.post(ctx, in)
		if err != nil {
			return sent, err
		}
		switch {
		case status == http.StatusOK && rep.Size != nil && *rep.Size == from+uint64(count):
			u.acked.Store(*rep.Size)
			u.known.Store(true)
			sent += count
			resends = 0
		case status == http.StatusConflict && rep.LastSize != nil:
			if resends++; resends > 2 {
				return sent, fmt.Errorf("upload: the controller's size keeps moving (%d)", *rep.LastSize)
			}
			last, was := *rep.LastSize, u.acked.Load()
			lost := u.known.Load() && last < was
			u.acked.Store(last)
			u.known.Store(true)
			if last > size {
				return sent, u.stop(ErrBehind)
			}
			if lost { // sent again from last; the controller lost what it had acknowledged
				return sent, fmt.Errorf("upload: the controller holds %d leaves of this log after acknowledging %d; "+
					"sending them again (look at the controller's store)", last, was)
			}
		case status == http.StatusBadRequest || status == http.StatusForbidden || status == http.StatusUnprocessableEntity:
			return sent, u.stop(fmt.Errorf("%w: %d %s: %s", ErrRefused, status, rep.Code, rep.Detail))
		default: // 404 during a topology change, 429, 5xx, a proxy's 502: retried
			return sent, fmt.Errorf("upload: controller answered %d %s: %s", status, rep.Code, rep.Detail)
		}
	}
}

// batch builds the post from from: at most n leaves and maxBytes of leaves, and fewer while its body would pass the
// controller's cap (base64 makes a third more).
func (u *Uploader) batch(from uint64, n int, maxBytes int64) ([]byte, int, error) {
	for {
		leaves, keyFiles, note, err := u.Log.Batch(from, n, maxBytes)
		if err != nil || len(leaves) == 0 {
			return nil, 0, err
		}
		in := objects.UploadPost{From: from, Checkpoint: string(note)}
		for _, l := range leaves {
			in.Leaves = append(in.Leaves, base64.StdEncoding.EncodeToString(l))
		}
		for _, k := range keyFiles {
			in.KeyFiles = append(in.KeyFiles, base64.StdEncoding.EncodeToString(k))
		}
		body, err := json.Marshal(&in)
		if err != nil {
			return nil, 0, err
		}
		if len(body) <= objects.UploadBodyCap {
			return body, len(leaves), nil
		}
		if len(leaves) == 1 {
			return nil, 0, errors.New("upload: one leaf makes a body over the cap")
		}
		n = len(leaves) / 2
	}
}

func (u *Uploader) stop(err error) error {
	if u.Count != nil {
		if errors.Is(err, ErrBehind) {
			u.Count("upload_behind")
		} else {
			u.Count("upload_refused")
		}
	}
	return err
}

func (u *Uploader) post(ctx context.Context, body []byte) (int, *reply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.URL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c := u.Client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("upload: controller not reached: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	var r reply
	_ = json.Unmarshal(b, &r)
	return resp.StatusCode, &r, nil
}

// Run uploads every interval until ctx ends. A failure is reported through report and retried, with the wait
// doubling up to 10 minutes while it lasts; ErrBehind and ErrRefused stop the loop: uploading over a log that lost
// leaves, or one the controller refused, would only hide that.
func (u *Uploader) Run(ctx context.Context, every time.Duration, report func(error)) error {
	wait := every
	for {
		if _, err := u.Once(ctx); err != nil {
			report(err)
			if errors.Is(err, ErrBehind) || errors.Is(err, ErrRefused) {
				return err
			}
			wait = min(2*wait, 10*time.Minute)
		} else {
			wait = every
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// CheckURL accepts https, or http to a loopback address (as the heartbeat does), with no user part.
func CheckURL(s string) error {
	bad := errors.New("upload URL: https, or http to a loopback address, with no user part")
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Host == "" {
		return bad
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return bad
}
