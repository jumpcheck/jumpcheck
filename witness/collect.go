package witness

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// Endpoint is one witness a log sends its checkpoints to: its add-checkpoint URL and its vkey from the manifest.
type Endpoint struct {
	URL  string // https://.../add-checkpoint
	Vkey string // as in the manifest's witnesses.keys
}

// Collector gathers cosignatures from a fleet's witnesses (H5): it asks every witness at once, so one witness down
// or slow costs nothing while k others answer. It remembers, per witness and log, the size the witness last
// cosigned, and when a witness answers 409 it retries once from the size the witness gives.
type Collector struct {
	Client  *http.Client  // nil: a client with Timeout
	Timeout time.Duration // per witness, per request; 0: 10 s
	eps     []*endpoint
}

type endpoint struct {
	url string
	vk  *objects.Vkey
	mu  sync.Mutex
	old map[string]uint64 // origin -> the size this witness last cosigned
}

// Outcome is what one witness did with one checkpoint.
type Outcome struct {
	Witness string // the witness name
	OK      bool
	Status  int    // the last HTTP status; 0 when the witness was not reached
	Err     string // why it gave no cosignature
}

// Proof returns the consistency proof of the log from size from to the checkpoint's size.
type Proof func(from uint64) ([]merkle.Hash, error)

// NewCollector parses the endpoints' vkeys.
func NewCollector(eps []Endpoint) (*Collector, error) {
	c := &Collector{}
	for _, e := range eps {
		vk, err := objects.ParseWitnessVkey(e.Vkey)
		if err != nil {
			return nil, fmt.Errorf("witness %s: vkey: %v", e.URL, err)
		}
		if !strings.HasPrefix(e.URL, "https://") && !strings.HasPrefix(e.URL, "http://127.0.0.1") && !strings.HasPrefix(e.URL, "http://localhost") && !strings.HasPrefix(e.URL, "http://[::1]") {
			return nil, fmt.Errorf("witness %s: https, or http on a loopback address", e.URL)
		}
		c.eps = append(c.eps, &endpoint{url: e.URL, vk: vk, old: map[string]uint64{}})
	}
	return c, nil
}

// Collect sends a log-signed checkpoint to every witness and returns the note with every cosignature that verified
// appended, and what each witness did. Whether the note now meets the quorum is for objects.VerifyCheckpoint to say.
func (c *Collector) Collect(ctx context.Context, note []byte, proof Proof) ([]byte, []Outcome) {
	text, _, ok := bytes.Cut(note, []byte("\n\n"))
	lines := strings.Split(string(text), "\n")
	out := make([]Outcome, len(c.eps))
	if !ok || len(lines) < 3 {
		for i, e := range c.eps {
			out[i] = Outcome{Witness: e.vk.Name, Err: "the checkpoint is malformed"}
		}
		return note, out
	}
	origin := lines[0]
	size, okS := parseUint(lines[1])
	root, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if !okS || err != nil || len(root) != 32 {
		for i, e := range c.eps {
			out[i] = Outcome{Witness: e.vk.Name, Err: "the checkpoint is malformed"}
		}
		return note, out
	}
	signed := append(append([]byte(nil), text...), '\n')
	cos := make([]string, len(c.eps))
	var wg sync.WaitGroup
	for i, e := range c.eps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cos[i], out[i] = c.one(ctx, e, note, signed, origin, size, root, proof)
		}()
	}
	wg.Wait()
	res := append([]byte(nil), note...)
	for _, l := range cos {
		res = append(res, l...)
	}
	return res, out
}

func (c *Collector) one(ctx context.Context, e *endpoint, note, signed []byte, origin string, size uint64, root []byte, proof Proof) (string, Outcome) {
	o := Outcome{Witness: e.vk.Name}
	e.mu.Lock() // one request at a time per witness: its old size is per log and sequential
	defer e.mu.Unlock()
	old := e.old[origin]
	for try := 0; try < 2; try++ {
		if old > size {
			o.Err = fmt.Sprintf("the witness cosigned size %d, above this checkpoint's %d: the log went back", old, size)
			return "", o
		}
		var p []merkle.Hash
		if old != 0 && old != size {
			var err error
			if p, err = proof(old); err != nil {
				o.Err = fmt.Sprintf("no consistency proof from %d: %v", old, err)
				return "", o
			}
		}
		status, body, err := c.post(ctx, e.url, old, p, note)
		o.Status = status
		if err != nil {
			o.Err = err.Error()
			return "", o
		}
		switch status {
		case http.StatusOK:
			line, err := checkLine(e.vk, body, origin, size, root, signed)
			if err != nil {
				o.Err = err.Error()
				return "", o
			}
			e.old[origin] = size
			o.OK = true
			return line, o
		case http.StatusConflict:
			n, ok := parseUint(strings.TrimSuffix(string(body), "\n"))
			if !ok || !bytes.HasSuffix(body, []byte("\n")) {
				o.Err = "409 without a size"
				return "", o
			}
			old = n
			e.old[origin] = n
			continue
		default:
			o.Err = fmt.Sprintf("refused: %s", strings.TrimSpace(string(body)))
			return "", o
		}
	}
	o.Err = "409 twice"
	return "", o
}

func (c *Collector) post(ctx context.Context, url string, old uint64, proof []merkle.Hash, note []byte) (int, []byte, error) {
	var b bytes.Buffer
	b.WriteString("old " + strconv.FormatUint(old, 10) + "\n")
	for _, h := range proof {
		b.WriteString(base64.StdEncoding.EncodeToString(h[:]) + "\n")
	}
	b.WriteString("\n")
	b.Write(note)
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &b)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "text/plain")
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("not reached: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// checkLine keeps exactly one signature line by the witness's key that verifies over this checkpoint.
func checkLine(vk *objects.Vkey, body []byte, origin string, size uint64, root, signed []byte) (string, error) {
	bad := errors.New("the answer is not a valid cosignature by this witness")
	s := string(body)
	if strings.Count(s, "\n") != 1 || !strings.HasSuffix(s, "\n") {
		return "", bad
	}
	rest, ok := strings.CutPrefix(strings.TrimSuffix(s, "\n"), sigPrefix+vk.Name+" ")
	if !ok {
		return "", bad
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(rest)
	if err != nil || len(raw) < 12 || !bytes.Equal(raw[:4], keyID(vk.Name, vk.Kind, vk.Raw)) {
		return "", bad
	}
	t := int64(binary.BigEndian.Uint64(raw[4:12]))
	if !objects.CosignatureValid(vk, origin, size, root, signed, t, raw[12:]) {
		return "", bad
	}
	return s, nil
}
