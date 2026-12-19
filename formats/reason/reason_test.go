package reason

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestRegistryMatchesSpec keeps All equal to the table in SPEC-formats.md section 16 (same codes, same order).
func TestRegistryMatchesSpec(t *testing.T) {
	b, err := os.ReadFile("../../SPEC-formats.md")
	if err != nil {
		t.Skip("spec not found:", err)
	}
	text := string(b)
	i, j := strings.Index(text, "## 16. Reason-code"), strings.Index(text, "## 17. Vectors")
	if i < 0 || j < i {
		t.Fatal("section 16 not found")
	}
	re := regexp.MustCompile("(?m)^[|] `([a-z][a-z0-9_]{2,31})` [|] .* [|]$")
	var want []string
	for _, m := range re.FindAllStringSubmatch(text[i:j], -1) {
		want = append(want, m[1])
	}
	if len(want) != len(All) {
		t.Fatalf("spec has %d codes, All has %d", len(want), len(All))
	}
	for k := range want {
		if want[k] != All[k] {
			t.Fatalf("code %d: spec %q, All %q", k, want[k], All[k])
		}
	}
}
