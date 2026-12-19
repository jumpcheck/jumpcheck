package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSteps covers the exit codes of the steps that need no keys: usage, a refused template, missing keys, the
// audit key and a collect before any genesis. The ceremony itself is tested end to end in package ceremony.
func TestSteps(t *testing.T) {
	dir := t.TempDir()
	call := func(args ...string) (int, string) {
		var o, e bytes.Buffer
		code := run(args, &o, &e)
		return code, o.String() + e.String()
	}
	if c, _ := call(); c != 2 {
		t.Errorf("no step: %d", c)
	}
	if c, _ := call("bogus"); c != 2 {
		t.Errorf("unknown step: %d", c)
	}
	if c, out := call("plan", "-dir", dir, "-profile", "vendor", "-label", "Brinkmann", "-customer", "Brinkmann",
		"-log-host", "logs.brinkmann.example"); c != 0 {
		t.Fatalf("plan: %d %s", c, out)
	}
	if c, _ := call("plan", "-dir", dir); c != 1 {
		t.Errorf("plan over an existing plan: %d", c)
	}
	if c, out := call("check", "-dir", dir); c != 1 || !strings.Contains(out, "refuse") {
		t.Errorf("check of an unfilled template: %d %s", c, out)
	}
	if c, out := call("keys", "-dir", dir); c != 3 || !strings.Contains(out, "-holder root-1") ||
		strings.Contains(out, "ssh-keygen") {
		t.Errorf("keys: one line per holder, no steps: %d %s", c, out)
	}
	if c, out := call("keys", "-dir", dir, "-holder", "root-1"); c != 3 ||
		!strings.Contains(out, "ssh-keygen -t ed25519-sk") || !strings.Contains(out, "send the holder") ||
		strings.Contains(out, `\`) || strings.Contains(out, "root-2") {
		t.Errorf("keys -holder: this holder's steps only, forward slashes: %d %s", c, out)
	}
	priv, pub := filepath.Join(t.TempDir(), "audit.key"), filepath.Join(t.TempDir(), "audit.pub")
	if c, out := call("keys", "-audit-out", priv, "-audit-pub", pub); c != 0 {
		t.Errorf("audit key: %d %s", c, out)
	}
	if c, out := call("keys", "-dir", dir, "-slot", "audit/audit", "-pub", pub); c != 3 ||
		!strings.Contains(out, "collected audit/audit") || !strings.Contains(out, "19 keys still missing") ||
		strings.Contains(out, "-holder root-1") {
		t.Errorf("collect the audit key: %d %s", c, out)
	}
	if c, out := call("collect", "-dir", dir); c != 1 || !strings.Contains(out, "genesis") {
		t.Errorf("collect before a genesis: %d %s", c, out)
	}
	if c, out := call("compile", "-dir", dir, "-example"); c != 0 || !strings.Contains(out, "fleet.toml") {
		t.Errorf("compile -example: %d %s", c, out)
	}
	if c, _ := call("compile", "-dir", dir, "-example"); c != 1 {
		t.Errorf("compile -example over an existing source: %d", c)
	}
	if c, out := call("compile", "-dir", dir); c != 1 || !strings.Contains(out, "genesis") {
		t.Errorf("compile before a fleet exists: %d %s", c, out)
	}
	if c, _ := call("show"); c != 2 {
		t.Errorf("show without a file: %d", c)
	}
	if c, _ := call("show", filepath.Join(dir, "plan.json")); c != 1 {
		t.Errorf("show of a plan: %d", c)
	}
	if c, _ := call("manifest"); c != 2 {
		t.Errorf("manifest without -dir: %d", c)
	}
	// CT-6: once a genesis exists, a step without the read-aloud pin, or with another, is refused (1), not usage.
	t.Setenv("JUMPCHECK_GENESIS", "")
	g := "sha256:" + strings.Repeat("ab", 32)
	if err := os.WriteFile(filepath.Join(dir, "genesis.txt"), []byte(g), 0o644); err != nil {
		t.Fatal(err)
	}
	if c, out := call("collect", "-dir", dir); c != 1 || !strings.Contains(out, "-genesis") {
		t.Errorf("collect without a pin: %d %s", c, out)
	}
	if c, out := call("collect", "-dir", dir, "-genesis", "sha256:"+strings.Repeat("cd", 32)); c != 1 ||
		!strings.Contains(out, "another fleet") {
		t.Errorf("collect with another pin: %d %s", c, out)
	}
	t.Setenv("JUMPCHECK_GENESIS", g)
	if c, out := call("collect", "-dir", dir); strings.Contains(out, "pinned genesis") ||
		strings.Contains(out, "-genesis") {
		t.Errorf("collect with the pin from the environment: %d %s", c, out)
	}
}
