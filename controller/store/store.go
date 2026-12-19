// Package store keeps one fleet on disk, in the layout of the auditor bundle (SPEC-formats 10.7), plus the epoch key
// files sealed to the audit key (epochs/<log>/<epoch>.json; a bundle's logs/<log>/keys/ holds leaf keys instead)
// and the ctl ledger's read index (reads/<request id>.json). Files are written once:
// each through a temporary file, synced and renamed, and a file is never replaced by other bytes, so what a
// restarted controller loads is what it appended before. The one exception is a node's last accepted heartbeat
// state (seen/<node>.json, S5): it is state, not a record, and is replaced the same way, whole and atomically.
package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// Dir is a fleet directory. It implements apiserver.Sink.
type Dir struct {
	root string
	mu   sync.Mutex
}

var rePath = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*$`)

// reLoad also admits what an auditor bundle carries beside the logs (SHA256SUMS).
var reLoad = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)

// fileCap bounds one stored file: a stored leaf, checkpoint, envelope or key file is far smaller.
const fileCap = 4 << 20

// Open reads every file under root (slash-separated relative paths; temporary files of an interrupted write are
// removed) and returns the directory as a Sink.
func Open(root string) (*Dir, map[string][]byte, error) {
	files := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasSuffix(rel, ".tmp") {
			return os.Remove(p) // a write that did not finish: it was never acknowledged
		}
		if !reLoad.MatchString(rel) || strings.Contains(rel, "..") {
			return fmt.Errorf("store: unexpected file %s", rel)
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		if info.Size() > fileCap {
			return fmt.Errorf("store: %s is over %d bytes", rel, fileCap)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[rel] = b
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return &Dir{root: root}, files, nil
}

// Put implements apiserver.Sink: it stores b at path, durably, once. The same bytes again are a no-op; other bytes
// at a stored path are an error, except under seen/ (replaceable), where they replace the file.
func (d *Dir) Put(path string, b []byte) error {
	if !rePath.MatchString(path) || strings.Contains(path, "..") || len(b) > fileCap {
		return fmt.Errorf("store: refused path %q", path)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	full := filepath.Join(d.root, filepath.FromSlash(path))
	if old, err := os.ReadFile(full); err == nil {
		if bytes.Equal(old, b) {
			return nil
		}
		if !replaceable(path) {
			return fmt.Errorf("store: %s already holds other bytes", path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(full)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := full + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, full)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// replaceable reports whether a stored file may be replaced by other bytes: only a node's heartbeat state
// (seen/<node>.json). Records (leaves, checkpoints, envelopes, keys, incidents, reads) stay write-once.
func replaceable(path string) bool {
	node, ok := strings.CutPrefix(path, "seen/")
	return ok && strings.HasSuffix(node, ".json") && !strings.Contains(node, "/")
}

// syncDir makes a rename durable. Windows cannot sync a directory handle; there the rename is as durable as NTFS
// makes it.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Load builds the served fleet from the files of a fleet directory: the auditor bundle part through
// apiserver.LoadAuditorBundle, then the key files. The fleet's Sink is left for the caller to set.
func Load(files map[string][]byte) (*apiserver.Fleet, error) {
	f, err := apiserver.LoadAuditorBundle(files)
	if err != nil {
		return nil, err
	}
	f.KeyFiles = map[string][]byte{}
	for p, b := range files {
		parts := strings.Split(p, "/")
		if len(parts) != 3 || parts[0] != "epochs" {
			continue
		}
		epoch, ok := strings.CutSuffix(parts[2], ".json")
		n, err := strconv.ParseInt(epoch, 10, 64)
		if !ok || err != nil || n < 1 {
			return nil, fmt.Errorf("store: %s: bad epoch", p)
		}
		f.KeyFiles[parts[1]+"/"+strconv.FormatInt(n, 10)] = b
	}
	// A node checkpoint the controller took but the witnesses did not cosign before it stopped (pending/<log>/<size>.txt,
	// SPEC-formats 8, J9): the largest above the last published one and within the leaves held waits again.
	f.Pending = map[string][]byte{}
	best := map[string]uint64{}
	for p, b := range files {
		parts := strings.Split(p, "/")
		if len(parts) != 3 || parts[0] != "pending" {
			continue
		}
		size, err := strconv.ParseUint(strings.TrimSuffix(parts[2], ".txt"), 10, 63)
		l := f.Logs[parts[1]]
		if err != nil || l == nil || size > uint64(len(l.Leaves)) || size <= best[parts[1]] {
			continue
		}
		if n := len(l.Checkpoints); n > 0 && l.Checkpoints[n-1].Size >= size {
			continue
		}
		best[parts[1]] = size
		f.Pending[parts[1]] = b
	}
	// The last accepted heartbeat state per node (seen/<node>.json, S5): a node restored to an older snapshot is seen
	// across a controller restart.
	f.Seen = map[string]*objects.HeartbeatSeen{}
	for p, b := range files {
		node, ok := strings.CutPrefix(p, "seen/")
		if !ok {
			continue
		}
		node, ok = strings.CutSuffix(node, ".json")
		if !ok || strings.Contains(node, "/") {
			continue
		}
		s, err := apiserver.LoadSeen(b)
		if err != nil {
			return nil, fmt.Errorf("store: %s: %w", p, err)
		}
		f.Seen[node] = s
	}
	return f, nil
}

// Prefixed returns the files under prefix (for example "reads/").
func Prefixed(files map[string][]byte, prefix string) map[string][]byte {
	out := map[string][]byte{}
	for p, b := range files {
		if strings.HasPrefix(p, prefix) {
			out[p] = b
		}
	}
	return out
}
