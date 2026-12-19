package upload

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
)

// tap records every byte a connection writes: what an on-path observer between node and controller sees.
type tap struct {
	net.Conn
	mu  *sync.Mutex
	out *bytes.Buffer
}

func (c tap) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.out.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

// TestUploadCarriesNoClearRecord (L5): the node's records are sealed at rest and in transit. A record with a marker
// is uploaded to the controller over TLS; neither the node's log files, nor the request the node builds (leaves and
// epoch key files, decoded), nor the bytes on the wire, nor what the controller stores hold the marker; the upload
// is accepted, and an upload URL in clear to another host is refused before anything is sent.
func TestUploadCarriesNoClearRecord(t *testing.T) {
	const marker = "L5-clear-marker alice@10.0.3.10:22"
	c := newController(t)
	ts := httptest.NewTLSServer(c.ts.Config.Handler)
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	l := nodeLog(t, c, dir)
	defer l.Close()
	for i := 0; i < 3; i++ {
		rec, _ := jcss.Encode(jcss.Obj{"v": 1, "kind": "node_event", "t": int64(now + i), "event": "start",
			"detail": jcss.Obj{"note": marker}})
		if _, err := l.Append(rec, nodelog.For("node_event")); err != nil {
			t.Fatal(err)
		}
	}

	// What the node builds: leaves and key files, decoded.
	leaves, keyFiles, _, err := l.Batch(0, 10, 1<<20)
	if err != nil || len(leaves) == 0 || len(keyFiles) == 0 {
		t.Fatalf("batch: %d leaves, %d key files: %v", len(leaves), len(keyFiles), err)
	}
	for i, b := range append(leaves, keyFiles...) {
		if bytes.Contains(b, []byte(marker)) || bytes.Contains(b, []byte("alice")) {
			t.Fatalf("item %d of the upload holds the record in clear", i)
		}
	}

	// What crosses the wire.
	var mu sync.Mutex
	var wire bytes.Buffer
	client := ts.Client()
	tr := client.Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return tap{Conn: conn, mu: &mu, out: &wire}, nil
	}
	client.Transport = tr
	u := &Uploader{URL: ts.URL + "/node/v1/fleets/" + c.fleet.ID + "/logs/node-2/leaves", Log: l, Client: client}
	n, err := u.Once(context.Background())
	if err != nil || u.Acked() != uint64(n) || n < 4 {
		t.Fatalf("upload over TLS: %d sent, acked %d: %v", n, u.Acked(), err)
	}
	sameLog(t, c, l)
	mu.Lock()
	got := wire.Bytes()
	mu.Unlock()
	if len(got) == 0 {
		t.Fatal("nothing captured on the wire")
	}
	for _, s := range []string{marker, "alice", `"leaves"`, "/node/v1/fleets/",
		base64.StdEncoding.EncodeToString(leaves[1])[:24]} {
		if bytes.Contains(got, []byte(s)) {
			t.Errorf("the wire holds %q in clear", s)
		}
	}
	// At rest: the node's log directory and the controller's store.
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(marker)) {
				t.Errorf("node file %s holds the record in clear", filepath.Base(p))
			}
		}
		return nil
	})
	c.sink.mu.Lock()
	stored := len(c.sink.files)
	for name, b := range c.sink.files {
		if bytes.Contains(b, []byte(marker)) {
			t.Errorf("controller file %s holds the record in clear", name)
		}
	}
	c.sink.mu.Unlock()
	if stored == 0 {
		t.Fatal("the controller stored nothing")
	}
	t.Logf("%d leaves uploaded over TLS; %d bytes on the wire, no marker, no request line, no leaf bytes", n, len(got))

	for _, bad := range []string{"http://controller.example/node/v1/fleets/x/logs/node-2/leaves",
		"http://10.0.0.5/node/v1/fleets/x/logs/node-2/leaves"} {
		if err := CheckURL(bad); err == nil {
			t.Errorf("upload URL in clear to another host accepted: %s", bad)
		}
	}
}
