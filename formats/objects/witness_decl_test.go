package objects

import "testing"

// The auditor reads who runs the witnesses in words, never a bare "2 of 2" (ceremony-toolset 3.3).
func TestWitnessDeclaration(t *testing.T) {
	in := func(p string) WitnessParty { return WitnessParty{Party: p} }
	ind := func(p string) WitnessParty { return WitnessParty{Party: p, Independent: true} }
	for _, c := range []struct {
		ps   []WitnessParty
		want string
	}{
		{nil, ""},
		{[]WitnessParty{in("Noordkust")}, "1 witness, internal to Noordkust"},
		{[]WitnessParty{in("Noordkust"), in("Noordkust")}, "2 witnesses, both internal to Noordkust"},
		{[]WitnessParty{in("Noordkust"), in("Noordkust"), in("Noordkust")}, "3 witnesses, all internal to Noordkust"},
		{[]WitnessParty{in("Noordkust"), in("Brinkmann")}, "2 witnesses, both internal: Noordkust, Brinkmann"},
		{[]WitnessParty{ind("Certa"), ind("Sigsum")}, "2 witnesses, both independent: Certa, Sigsum"},
		{[]WitnessParty{in("Noordkust"), ind("Certa")}, "2 witnesses: 1 internal (Noordkust), 1 independent (Certa)"},
	} {
		if got := (&AuditReport{WitnessParties: c.ps}).WitnessDeclaration(); got != c.want {
			t.Errorf("%v: got %q, want %q", c.ps, got, c.want)
		}
	}
	for s, ok := range map[string]bool{"Noordkust": true, "Certa Audit B.V.": true, "R&D (Emmen) / OT-1": true,
		"": false, " Noordkust": false, "Noordkust ": false, "Noord  kust": false, "Noord\tkust": false,
		"Noordk" + string(rune(0xfc)) + "st": false, "-Noordkust": false} {
		if PartyLabel(s) != ok {
			t.Errorf("PartyLabel(%q) = %v", s, !ok)
		}
	}
}
