package main

import (
	"os"
	"strings"
	"testing"
)

// TestUnitCarriesTheStopRules pins the lines of deploy/systemd/jumpcheck-node.service that SPEC-node-split 2 and 7
// require (P4, SR-7): the control group as the second stop within 5 s, a restart, the lowered OOM score, and the
// namespaces the workers need (6.3). It also refuses ProtectClock, whose filter refuses adjtimex (M5).
func TestUnitCarriesTheStopRules(t *testing.T) {
	b, err := os.ReadFile("../../deploy/systemd/jumpcheck-node.service")
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "[") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			set[k] = v
		}
	}
	for k, want := range map[string]string{
		"KillMode":           "control-group",
		"TimeoutStopSec":     "5s",
		"Restart":            "always",
		"OOMScoreAdjust":     "-500",
		"NoNewPrivileges":    "yes",
		"RestrictNamespaces": "user net pid ipc",
	} {
		if got := set[k]; got != want {
			t.Errorf("%s=%q, want %q (SPEC-node-split 2, 6.3, 7)", k, got, want)
		}
	}
	if _, ok := set["ProtectClock"]; ok {
		t.Error("ProtectClock is set: its filter refuses adjtimex, so the node cannot read the synchronised flag (M5)")
	}
}
