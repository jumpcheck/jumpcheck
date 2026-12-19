package ceremony

import (
	"regexp"
	"testing"
)

// U5: people read the role descriptions and the plan check; internal decision ids (C-D4, CT-7, U8) do not belong
// there.
func TestNoInternalIDsInUserText(t *testing.T) {
	id := regexp.MustCompile(`\b[A-Z]{1,2}-[A-Z]?[0-9]+\b`)
	for _, lim := range roleLimits {
		if id.MatchString(lim.what) {
			t.Errorf("role %s: %q", lim.name, lim.what)
		}
	}
	for _, prof := range []string{"customer", "customer-sites", "vendor"} {
		p, err := NewPlan(prof, "Fleet", "Customer", "logs.customer.example")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range Check(p) {
			if id.MatchString(f.Text) {
				t.Errorf("%s: check says %q", prof, f.Text)
			}
		}
	}
}

// PA-14: the plan check refuses a maintainer quorum of all keys, and one person holding two maintainer keys.
func TestMaintainerQuorumChecks(t *testing.T) {
	has := func(p *Plan, want string) bool {
		for _, f := range Check(p) {
			if f.Level == "refuse" && regexp.MustCompile(want).MatchString(f.Text) {
				return true
			}
		}
		return false
	}
	p, err := NewPlan("customer", "Fleet", "Customer", "logs.customer.example")
	if err != nil {
		t.Fatal(err)
	}
	if has(p, `^Maintainer`) {
		t.Fatal("the template's maintainer role is refused")
	}
	p.Roles["maintainer"].K = 2
	if !has(p, `^Maintainer: 2 of 2 keys must sign`) {
		t.Error("k = n not refused")
	}
	p.Roles["maintainer"].K = 1
	for i := range p.Roles["maintainer"].Holders {
		p.Roles["maintainer"].Holders[i].Name = "Ingrid"
	}
	if !has(p, `holds two maintainer keys`) {
		t.Error("one person with both maintainer keys not refused")
	}
}
