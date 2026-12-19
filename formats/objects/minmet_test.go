package objects

import (
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// I5: a person counts once, also towards approvals.min.
func TestMinMetCountsAPersonOnce(t *testing.T) {
	min, err := jcss.Parse([]byte(`{"fido":1,"keyclerk":1}`), jcss.Options{MaxBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	p := func(types ...string) map[string]bool {
		m := map[string]bool{}
		for _, x := range types {
			m[x] = true
		}
		return m
	}
	for _, c := range []struct {
		name    string
		counted map[string]map[string]bool
		want    bool
	}{
		{"one person with both types", map[string]map[string]bool{"/a": p("fido", "keyclerk")}, false},
		{"two people, one with both", map[string]map[string]bool{"/a": p("fido", "keyclerk"), "/b": p("fido")}, true},
		{"two keyclerk people", map[string]map[string]bool{"/a": p("keyclerk"), "/b": p("keyclerk")}, false},
		{"the both-types person must take keyclerk", map[string]map[string]bool{"/a": p("fido", "keyclerk"),
			"/b": p("fido"), "/c": p("fido")}, true},
	} {
		if got := minMet(c.counted, min); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestMinMetIsPolynomial(t *testing.T) { // many signers must not explode the search
	min, _ := jcss.Parse([]byte(`{"keyclerk":4}`), jcss.Options{MaxBytes: 64})
	counted := map[string]map[string]bool{}
	for i := 0; i < 64; i++ {
		counted["/p"+string(rune('A'+i%26))+string(rune('a'+i/26))] = map[string]bool{"fido": true}
	}
	if minMet(counted, min) {
		t.Fatal("met without any keyclerk approver")
	}
}
