package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// The witnesses file names only witnesses the manifest lists: another key would never count toward the quorum.
func TestWitnessesFile(t *testing.T) {
	f, err := apiserver.LoadAuditorBundle(vecgen.DemoBundle())
	if err != nil {
		t.Fatal(err)
	}
	manEnv := f.Manifests[len(f.Manifests)-1]
	e, err := envelope.Parse(manEnv, objects.BundleCap)
	if err != nil {
		t.Fatal(err)
	}
	man, err := objects.ParseManifest(e.Payload)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := man.V.Get("witnesses")
	ks, _ := w.Get("keys")
	listed := ks.Arr[0].Str
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "w.txt")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := collector(write("# demo witness\n\nhttps://w1.example/add-checkpoint "+listed+"\n"), manEnv); err != nil {
		t.Fatalf("listed witness refused: %v", err)
	}
	other := strings.Replace(listed, "witness-a1.example", "witness-z.example", 1)
	for _, tc := range []struct{ body, want string }{
		{"https://w1.example/add-checkpoint " + other + "\n", "line 1"},
		{"https://w1.example/add-checkpoint\n", "line 1"},
		{"# nothing\n", "no witnesses"},
		{"http://w1.example/add-checkpoint " + listed + "\n", "https"},
	} {
		if _, err := collector(write(tc.body), manEnv); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%q: got %v, want %q", tc.body, err, tc.want)
		}
	}
}
