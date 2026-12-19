package node

import (
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// TestOneConnectionPerBrowserSessionKey: section 12.3 step 11 (R21). A second connection with the same browser session
// key is refused while the first holds it; after the first closes the key is free again; native sessions hold nothing.
func TestOneConnectionPerBrowserSessionKey(t *testing.T) {
	n := &Node{sessKeys: map[string]bool{}}
	browser := &objects.Session{Origin: "browser", SessionKey: "SHA256:session"}
	first, second := &login{}, &login{}
	if !n.holdSessionKey(first, browser) || first.heldKey != "SHA256:session" {
		t.Fatal("the first connection should hold the key")
	}
	if n.holdSessionKey(second, browser) || second.heldKey != "" {
		t.Fatal("a second connection with the same session key should be refused")
	}
	delete(n.sessKeys, first.heldKey) // what handle's deferred cleanup does at close
	if !n.holdSessionKey(second, browser) {
		t.Fatal("after the first connection closed the key should be free")
	}
	// A second authentication on one connection releases what the first held.
	other := &objects.Session{Origin: "browser", SessionKey: "SHA256:other"}
	if !n.holdSessionKey(second, other) || n.sessKeys["SHA256:session"] || second.heldKey != "SHA256:other" {
		t.Fatal("a re-authentication should release the earlier key")
	}
	delete(n.sessKeys, second.heldKey)
	native := &objects.Session{Origin: "native"}
	if !n.holdSessionKey(&login{}, native) || !n.holdSessionKey(&login{}, native) || len(n.sessKeys) != 0 {
		t.Fatal("native sessions hold no key")
	}
}
