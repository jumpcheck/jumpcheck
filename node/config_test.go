package node

import (
	"strings"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// TestVersionIsTheBinarys: U1 compares min_version with the running binary's version (walkthrough S1). A node file
// that names another version is refused, so editing the field cannot lift a binary over min_version.
func TestVersionIsTheBinarys(t *testing.T) {
	now := time.Now().Unix()
	kit := vecgen.LabKit(now, 3600)
	file := kit["nodes/node-1/node.json"]
	st, err := Load(file, now)
	if err != nil {
		t.Fatalf("lab kit node file: %v", err)
	}
	if st.Bundle.Version != Version {
		t.Fatalf("bundle context version %q, want the binary's %q", st.Bundle.Version, Version)
	}
	edited := strings.Replace(string(file), `"version":"`+Version+`"`, `"version":"9.9.9"`, 1)
	if edited == string(file) {
		t.Fatal("test setup: version field not found in the node file")
	}
	if _, err := Load([]byte(edited), now); err == nil || !strings.Contains(err.Error(), "not this binary's version") {
		t.Fatalf("edited version accepted: %v", err)
	}
	old := Version
	defer func() { Version = old }()
	Version = "0.9.0" // a binary below the lab bundle's min_version, with a node file that claims to match it
	low := strings.Replace(string(file), `"version":"`+old+`"`, `"version":"0.9.0"`, 1)
	if _, err := Load([]byte(low), now); err == nil || !strings.Contains(err.Error(), "version_below_minimum") {
		t.Fatalf("binary below min_version accepted: %v", err)
	}
}
