package node

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// signReset signs a time reset for node-1 of the lab kit with the timereset role's test key.
func signReset(t *testing.T, l *lab, nonce []byte, newFloor, maxIssued int64) []byte {
	t.Helper()
	k, err := ssh.ParseRawPrivateKey(l.kit["fleet/timereset"])
	if err != nil {
		t.Fatal(err)
	}
	st := l.states["node-1"]
	p, err := jcss.Encode(jcss.Obj{"v": 1, "typ": objects.NSTimeReset, "fleet": st.Fleet, "node": "node-1",
		"nonce":     base64.StdEncoding.EncodeToString(nonce),
		"bundle":    jcss.Obj{"serial": int64(st.Bundle.HighWater), "digest": objects.Digest(st.Node.Bundle.Payload)},
		"new_floor": newFloor, "max_issued": maxIssued, "reason": "clock_glitch", "issued": time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(*k.(*ed25519.PrivateKey), objects.NSTimeReset, p)
	if err != nil {
		t.Fatal(err)
	}
	return envelope.Encode(p, sig)
}

// S6: a forward clock glitch left node-1's persisted floor in 2099, so every login is refused (clock_regress). A
// time reset signed by the timereset role lowers the floor; logins stay refused (reset_pending) until the follow-up
// bundle is applied, and then they pass. A restart in between keeps the reset pending.
func TestTimeResetRecoversAForwardGlitch(t *testing.T) {
	const y2099 = 4070908800
	state := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(state, []byte(`{"v":1,"floor":4070908800,"spent":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	lab := func() *lab {
		return newLab(t, now, func(id string, c *Config) {
			if id == "node-1" {
				c.StatePath = state
			}
		})
	}
	l := lab()
	n1, st := l.nodes["node-1"], l.states["node-1"]
	if st.Node.Floor != y2099 {
		t.Fatalf("floor %d, want the glitched 2099", st.Node.Floor)
	}
	if _, err := l.reach("ok"); err == nil {
		t.Fatal("a login passed under a 2099 floor")
	}
	iv, _ := st.Node.Bundle.Wrapper.Get("issued")
	issued := int64(iv.Num) // node-1's bundle: the reset lowers the floor to its issued time
	nonce := append([]byte(nil), st.Node.ResetNonce...)
	// A reset for an old nonce is refused and changes nothing.
	if err := n1.ApplyReset(signReset(t, l, make([]byte, 16), issued, now+3600)); err == nil {
		t.Fatal("a reset with a stale nonce was applied")
	}
	if err := n1.ApplyReset(signReset(t, l, nonce, issued, now+3600)); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if st.Node.Floor >= y2099 || st.Node.Reset == nil || string(st.Node.ResetNonce) == string(nonce) {
		t.Fatalf("after the reset: floor %d, pending %v, nonce replaced %v", st.Node.Floor, st.Node.Reset,
			string(st.Node.ResetNonce) != string(nonce))
	}
	if r := l.last("node-1", "node_event"); r == nil || r["event"] != "time_reset" {
		t.Fatalf("node_event record: %v", r)
	}
	if err := n1.ApplyReset(signReset(t, l, nonce, issued, now+3600)); err == nil {
		t.Fatal("the same reset applied twice")
	}
	if _, err := l.reach("ok"); err == nil {
		t.Fatal("a login passed while the reset is pending")
	}
	if n1.Count("auth_refused:reset_pending") == 0 {
		t.Fatal("the pending reset was not the refusal")
	}
	var saved persisted
	b, _ := os.ReadFile(state)
	if err := json.Unmarshal(b, &saved); err != nil || saved.Reset == nil || saved.Floor != issued {
		t.Fatalf("state file after the reset: %s", b)
	}

	// A restart keeps the reset pending and the lowered floor, whatever the bundle in force says. (The first lab's
	// nodes stay up on their own listeners and are not called again.)
	l = lab()
	n1, st = l.nodes["node-1"], l.states["node-1"]
	if st.Node.Reset == nil || st.Node.Floor >= y2099 {
		t.Fatalf("after a restart: pending %v, floor %d", st.Node.Reset, st.Node.Floor)
	}
	changed, err := n1.Apply(l.kit["nodes/node-1/bundle-after-reset.env"])
	if err != nil || !changed {
		t.Fatalf("follow-up bundle: %v %v", changed, err)
	}
	if st.Node.Reset != nil {
		t.Fatal("the reset is still pending after its follow-up bundle")
	}
	c, err := l.reach("ok")
	if err != nil {
		t.Fatalf("login after the follow-up bundle: %v", err)
	}
	echoes(t, c)
	b, _ = os.ReadFile(state)
	if strings.Contains(string(b), `"reset"`) {
		t.Fatalf("the state file still holds the reset: %s", b)
	}
}

// S2: the node ran, its floor reached real time and was persisted; the wall clock is then set back 24 h and the node
// restarts. Opens are refused with clock_regress: the floor (section 1.5) comes from the state file, not the clock.
// The bundle in force was issued two days earlier, so its window does not explain the refusal. On a box, S2 also
// needs the real clock set back.
func TestClockSetBackAndRestartRefusesOpens(t *testing.T) {
	now := time.Now().Unix()
	state := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(state, []byte(fmt.Sprintf(`{"v":1,"floor":%d,"spent":{}}`, now)), 0o600); err != nil {
		t.Fatal(err)
	}
	l := newLab(t, now-2*86400, func(id string, c *Config) {
		if id == "node-1" {
			c.StatePath = state
			c.Now = func() int64 { return now - 86400 }
		}
	})
	if _, err := l.reach("ok"); err == nil {
		t.Fatal("a login passed with the wall clock 24 h behind the persisted floor")
	}
	if n := l.nodes["node-1"].Count("auth_refused:clock_regress"); n == 0 {
		t.Fatalf("the refusal was not clock_regress: %d", n)
	}
	var saved persisted
	b, _ := os.ReadFile(state)
	if err := json.Unmarshal(b, &saved); err != nil || saved.Floor < now {
		t.Fatalf("the floor went down with the clock: %s", b)
	}
}
