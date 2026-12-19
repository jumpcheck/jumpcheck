package node

import (
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// H16 spike (R-D2, R-D5): under pred_auth key node-3 sends a nonce line to node-1's connection, node-1 answers with
// a statement signed by its host key before the client's bytes, and node-3's step 11 checks it. The client never
// sees the nonce line. A connection from node-1's address without a statement is hop_proof.
func TestHopStatement(t *testing.T) {
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id == "node-3" {
			p := c.State.Node.Bundle.Policy
			for i := range p.Obj { // pred_auth is required (draft 7): the lab's policy says address
				if p.Obj[i].Name == "pred_auth" {
					p.Obj[i].Val = jcss.Value{Kind: jcss.String, Str: "key"}
				}
			}
		}
	})
	c, err := l.reach("ok")
	if err != nil {
		t.Fatalf("reach under pred_auth key: %v", err)
	}
	echoes(t, c)
	c.Close()
	r := l.last("node-3", "auth_ok")
	if r == nil || r["pred_node"] != "node-1" || r["hop"] == nil {
		t.Fatalf("node-3 auth_ok hop %v pred_node %v", r["hop"] != nil, r["pred_node"])
	}
	if err := v2(l.states["node-3"], r, r["user_sig"].(string)); err != nil {
		t.Errorf("auth_ok with a hop statement does not pass V2: %v", err)
	}
	if got := l.nodes["node-1"].Count("hop_statement"); got != 1 {
		t.Errorf("node-1 hop_statement %d, want 1", got)
	}

	// the user's own client from node-1's address (127.0.0.2 maps to it): no statement, hop_proof
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
	conn, err := d.Dial("tcp", l.addr["node-3"])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, _, _, err := ssh.NewClientConn(conn, "10.0.2.10:22", clientConfig(l.signer("ok"))); err == nil {
		t.Error("a login from node-1's address without a hop statement passed")
	}
	if r := l.last("node-3", "refused"); r == nil || r["reason"] != "hop_proof" {
		t.Errorf("node-3 refusal %v, want hop_proof", r)
	}
}
