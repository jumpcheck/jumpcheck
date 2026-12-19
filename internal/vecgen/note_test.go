package vecgen

import (
	"testing"

	"golang.org/x/mod/sumdb/note"
)

// The signed-note key strings and log signatures agree with golang.org/x/mod/sumdb/note (section 11 cross-check).
func TestNoteAgrees(t *testing.T) {
	g := newGen()
	k := g.kr.Ed("log-a-node-1", "log")
	name := "logs.a.example/jumpcheck/x/node-1"
	want, err := note.NewEd25519VerifierKey(name, k.Pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := VKey(name, 0x01, k.Pub); got != want {
		t.Fatalf("VKey differs from note:\n got %s\nwant %s", got, want)
	}
	v, err := note.NewVerifier(want)
	if err != nil {
		t.Fatal(err)
	}
	signed := signNote(name+"\n5\n"+B64(make([]byte, 32))+"\n", logSigner(name, k))
	n, err := note.Open(signed, note.VerifierList(v))
	if err != nil || len(n.Sigs) != 1 {
		t.Fatalf("note does not open the log's checkpoint: %v", err)
	}
}
