package data

import "testing"

func TestCounterRegistry(t *testing.T) {
	reg := CounterRegistry()
	names := CounterNames()
	if len(reg) != len(names) || len(reg) == 0 {
		t.Fatalf("%d entries, %d names", len(reg), len(names))
	}
	for i, c := range reg {
		if c.Name != names[i] || c.Kind == "" || (c.Kind == "verdict") != (len(c.Reasons) > 0) {
			t.Errorf("entry %d: %+v", i, c)
		}
	}
	if r := reg[0]; r.Name != "refused_ticket_holder" || len(r.Reasons) != 2 || r.Reasons[1] != "delegation_holder" {
		t.Errorf("first entry: %+v", r)
	}
}
