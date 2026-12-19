package jcss

import "testing"

func TestAnyReencodes(t *testing.T) {
	in := `{"a":[1,"x",true,{"b":2}],"c":"d","e":false}`
	v, err := Parse([]byte(in), Options{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := Encode(v.Any())
	if err != nil || string(out) != in {
		t.Fatalf("got %s, %v", out, err)
	}
}
