package objects

import (
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

func parse(t *testing.T, o jcss.Obj) *jcss.Value {
	t.Helper()
	b, err := jcss.Encode(o)
	if err != nil {
		t.Fatal(err)
	}
	v, err := jcss.Parse(b, jcss.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// J12: a node meets isolation_min only when split and at or above every member present.
func TestIsolationMeets(t *testing.T) {
	full := Isolation{Mode: "split", NS: []string{"user", "net", "pid", "ipc"}, LandlockABI: 6, Seccomp: true}
	uid := Isolation{Mode: "split", UIDSeparated: true, LandlockABI: 4, Seccomp: true}
	dev := Isolation{Mode: "dev_unsandboxed"}
	min := func(m jcss.Obj) *jcss.Value { return parse(t, jcss.Obj{"isolation_min": m}) }
	for _, c := range []struct {
		name   string
		policy *jcss.Value
		iso    Isolation
		want   bool
	}{
		{"no minimum, unsandboxed", parse(t, jcss.Obj{"x": 1}), dev, true},
		{"no policy", nil, dev, true},
		{"seccomp, unsandboxed", min(jcss.Obj{"seccomp": true}), dev, false},
		{"all namespaces, namespaces", min(jcss.Obj{"ns": []any{"user", "net", "pid", "ipc"}}), full, true},
		{"all namespaces, uid fallback", min(jcss.Obj{"ns": []any{"user", "net", "pid", "ipc"}}), uid, false},
		{"uid separation, uid fallback", min(jcss.Obj{"uid_separated": true}), uid, true},
		{"uid separation, namespaces", min(jcss.Obj{"uid_separated": true}), full, false},
		{"ABI 5, ABI 4", min(jcss.Obj{"landlock_abi": int64(5)}), uid, false},
		{"ABI 5, ABI 6", min(jcss.Obj{"landlock_abi": int64(5)}), full, true},
		{"seccomp, no mode", min(jcss.Obj{"seccomp": true}), Isolation{Seccomp: true, LandlockABI: 6}, false},
	} {
		if got := IsolationMeets(c.policy, c.iso); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// J12: node_event unclosed ends every earlier access of its log that has no close; other logs and closed accesses
// are untouched.
func TestLedgerUnclosed(t *testing.T) {
	rep := &AuditReport{}
	rep.Accesses = []*Access{{Log: "node-1", SID: "a", Time: 100}, {Log: "node-1", SID: "b", Time: 100, Closed: true,
		DurMS: 7000}, {Log: "node-2", SID: "c", Time: 100}}
	rec := &Record{Kind: "node_event", V: parse(t, jcss.Obj{"v": 1, "kind": "node_event", "t": int64(160),
		"event": "unclosed", "detail": jcss.Obj{"count": int64(1)}})}
	if err := rep.ledger("node-1", rec, map[string]*Access{}); err != nil {
		t.Fatal(err)
	}
	a, b, c := rep.Accesses[0], rep.Accesses[1], rep.Accesses[2]
	if !a.Closed || !a.Unclosed || a.DurMS != 60000 {
		t.Errorf("open access of the log: %+v, want closed by unclosed after 60 s", a)
	}
	if b.Unclosed || b.DurMS != 7000 {
		t.Errorf("closed access changed: %+v", b)
	}
	if c.Closed || c.Unclosed {
		t.Errorf("another log's access changed: %+v", c)
	}
}

// TestIsolationObjIsCanonical: the heartbeat a lab node sent on box day 1 (S5), with its isolation member as Obj
// writes it, passes the heartbeat's own checks: the ns set travels sorted (SPEC-formats 1). Unsorted, every heartbeat
// of a real node was refused as enc_not_canonical.
func TestIsolationObjIsCanonical(t *testing.T) {
	const pre = `{"binary_digest":"sha256:61b9ff0fc93b0913ef13f45576563008d81a31e953be6ebad09bb6596841cf21",` +
		`"boot_count":2,"bundle_serial":1,"checkpoint":{"root":"WZCPHNB2EXE/5bXK0VQsh+WKdpq8lCYRZzr7qKqReos=","size":2},` +
		`"counters":{"upload_behind":1},"flags":["time_unauthenticated"],"fleet":"cea2865eea286e6d9e303a7064fcfde0",` +
		`"floor":1797276320,"isolation":`
	const post = `,"manifest_serial":2,"node":"node-2","reset_nonce":"lmUTf1N6y9s00m36gpkiWA==","seq":111,` +
		`"spool":{"bytes":0,"evidence_from":3,"gaps":0},"time":1797280467,"topology_serial":1,` +
		`"typ":"jumpcheck-heartbeat-v1","v":1,"version":"1.1.0"}`
	for _, ns := range [][]string{IsolationNS, {"pid", "user"}, {"net"}} {
		iso, err := jcss.Encode(jcss.Obj(Isolation{Mode: "split", NS: ns, LandlockABI: 4, Seccomp: true}.Obj()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := payloadSteps([]byte(pre+string(iso)+post), NSHeartbeat, HeartbeatCap, heartbeatSchema()); err != nil {
			t.Errorf("ns %v: the heartbeat is refused: %v", ns, err)
		}
	}
}
