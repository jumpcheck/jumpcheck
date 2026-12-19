// Package api holds the controller's OpenAPI document (ADR-0018). This test keeps it honest: it parses, every
// reference resolves, every operation states its tier and scopes the way ADR-0018 says, and every reason code it
// names is in the registry.
package api

import (
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

func load(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("openapi.json does not parse: %v", err)
	}
	return doc
}

func walk(v any, f func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		f(x)
		for _, c := range x {
			walk(c, f)
		}
	case []any:
		for _, c := range x {
			walk(c, f)
		}
	}
}

func TestRefsResolve(t *testing.T) {
	doc := load(t)
	walk(doc, func(m map[string]any) {
		r, ok := m["$ref"].(string)
		if !ok {
			return
		}
		if !strings.HasPrefix(r, "#/") {
			t.Errorf("external ref %q", r)
			return
		}
		var cur any = doc
		for _, p := range strings.Split(r[2:], "/") {
			mm, ok := cur.(map[string]any)
			if !ok {
				t.Errorf("ref %q does not resolve", r)
				return
			}
			if cur, ok = mm[p]; !ok {
				t.Errorf("ref %q does not resolve at %q", r, p)
				return
			}
		}
	})
}

var methods = []string{"get", "put", "post", "delete", "patch"}

func TestOperations(t *testing.T) {
	doc := load(t)
	paths := doc["paths"].(map[string]any)
	ids := map[string]bool{}
	for p, item := range paths {
		if !strings.HasPrefix(p, "/fleets/{fleet}/") {
			t.Errorf("%s: every path is fleet-scoped (ADR-0010, ADR-0018 point 1)", p)
		}
		for _, m := range methods {
			op, ok := item.(map[string]any)[m].(map[string]any)
			if !ok {
				continue
			}
			where := m + " " + p
			id, _ := op["operationId"].(string)
			if id == "" || ids[id] {
				t.Errorf("%s: missing or duplicate operationId %q", where, id)
			}
			ids[id] = true
			tier, _ := op["x-jumpcheck-tier"].(string)
			if !slices.Contains([]string{"t0", "t1", "own", "write"}, tier) {
				t.Errorf("%s: x-jumpcheck-tier %q", where, tier)
			}
			sec, _ := op["security"].([]any)
			if len(sec) == 0 {
				t.Errorf("%s: no security; every request needs a token (ADR-0018 R5)", where)
			}
			for _, s := range sec {
				scopes := s.(map[string]any)["oauth"].([]any)
				if len(scopes) == 0 {
					t.Errorf("%s: a security entry with no scope", where)
				}
				for _, sc := range scopes {
					if tier == "t0" && sc != "read:t0" {
						t.Errorf("%s: a T0 operation asks for %v", where, sc)
					}
					if tier != "t0" && sc == "read:t0" {
						t.Errorf("%s: read:t0 is not enough above T0", where)
					}
				}
			}
			if tier == "t1" && !strings.HasPrefix(p, "/fleets/{fleet}/reads") {
				t.Errorf("%s: reads above T0 go through /reads only (ADR-0018 R2)", where)
			}
			if resp, _ := op["responses"].(map[string]any); resp["default"] == nil {
				t.Errorf("%s: no default problem response (ADR-0018 point 7)", where)
			}
			codes, _ := op["x-jumpcheck-codes"].([]any)
			for _, c := range codes {
				if !slices.Contains(reason.All, c.(string)) {
					t.Errorf("%s: %v is not a registry code (SPEC-formats 16)", where, c)
				}
			}
		}
	}
	// The T0 resources and the handshake that ADR-0018 points 3 and 4 name.
	want := []string{"listLogs", "listCheckpoints", "getConsistency", "getInclusion", "listLeaves", "listManifests",
		"listTopologies", "listWitnesses", "listHeartbeats", "openRead", "submitReceipt", "getReadEvidence"}
	var missing []string
	for _, w := range want {
		if !ids[w] {
			missing = append(missing, w)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("operations missing: %v", missing)
	}
}

// The read query's tier set and the read receipt's must agree (SPEC-formats 10.6), and every resource ADR-0018
// point 5 puts behind the handshake must be queryable.
func TestReadQuery(t *testing.T) {
	q := load(t)["components"].(map[string]any)["schemas"].(map[string]any)["ReadQuery"].(map[string]any)
	props := q["properties"].(map[string]any)
	tiers := props["tier"].(map[string]any)["enum"].([]any)
	if len(tiers) != 2 || tiers[0] != "t1" || tiers[1] != "t2" {
		t.Errorf("tier enum %v, want [t1 t2]", tiers)
	}
	res := props["resource"].(map[string]any)["enum"].([]any)
	for _, r := range []string{"accesses", "sessions", "requests", "bundles", "readers", "bundle-requests", "bundle-download"} {
		if !slices.Contains(res, any(r)) {
			t.Errorf("resource %q not queryable", r)
		}
	}
	for _, r := range res {
		if r == "heartbeats" {
			t.Errorf("heartbeats are T0 (ADR-0018 R3); they have no place behind the handshake")
		}
	}
}
