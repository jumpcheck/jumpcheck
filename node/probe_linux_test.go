//go:build linux

package node

import (
	"os"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/node/sandbox"
)

// The isolation probe (SPEC-node-split 6.4) reports each layer only when its own step passed, and the split is
// refused without separation (2 step 3).
func TestIsolationProbe(t *testing.T) {
	if sandbox.LandlockABI() < 1 {
		t.Skip("Landlock is not available on this kernel")
	}
	_, iso, err := ProcessSplit(SplitOptions{})
	switch {
	case err == nil:
		if len(iso.NS) != 4 || iso.LandlockABI < 1 || !iso.Seccomp || iso.Mode != "split" {
			t.Fatalf("namespaces: %v", iso)
		}
	case strings.Contains(err.Error(), "no worker separation"):
		t.Logf("namespaces refused on this host: %v", err)
	default:
		t.Fatal(err)
	}
	t.Logf("namespaces: %v", iso)

	if os.Getuid() == 0 {
		_, iso, err = ProcessSplit(SplitOptions{noNS: true, WorkerUID: 65534, WorkerGID: 65534})
		if err != nil || !iso.UIDSeparated || len(iso.NS) != 0 || iso.LandlockABI < 1 || !iso.Seccomp {
			t.Fatalf("uid fallback: %v %v", iso, err)
		}
		t.Logf("uid fallback: %v", iso)
	}

	_, _, err = ProcessSplit(SplitOptions{noNS: true})
	if err == nil || !strings.HasPrefix(err.Error(), "sandbox_unavailable") {
		t.Fatalf("no separation at all: %v, want sandbox_unavailable", err)
	}
	if _, iso, err := ProcessSplit(SplitOptions{Unsandboxed: true}); err != nil || iso.Mode != "dev_unsandboxed" {
		t.Fatalf("unsandboxed: %v %v", iso, err)
	}
}
