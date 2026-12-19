package vecgen

import (
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// wgLineCap is section 10.9's Warpgate line limit, written here from the text (the generator does not import the
// verifier).
const wgLineCap = 8192

// warpgateVectors: the Warpgate part of the bastion log of section 10.9 (case V6). One adapter log `bst-wg`: an
// epoch leaf, its bastion_config, then the lines. The line texts are Warpgate v0.32.0's JSON log of the spike
// (evidence/2026-12-15-warpgate-log-spike.txt), plus the red team's forms (W6, W7, W15).
func (k *leafKit) warpgateVectors() {
	g, f := k.g, k.f
	const bst = "bst-wg"
	ek := epochKey(bst, 1)
	held := Obj{"keystore": set(k.audit.Name)}
	e0 := Enc(k.epochLeaf(bst, 0, 1))
	files := []any{Obj{"log": bst, "epoch": 1, "file": B64(k.keyFile(bst, 1, bst, ek))}}
	cfgText := []byte("http:\n  listen: '[::]:8888'\nssh:\n  enable: true\n  listen: '[::]:2222'\n" +
		"# ExecStart: /usr/local/bin/warpgate --config /etc/warpgate.yaml --log-format json run\n# RUST_LOG: unset\n")
	cfg := rec("bastion_config", "source", "warpgate", "version", "warpgate v0.32.0", "config", B64(cfgText),
		"digest", Digest(cfgText), "allows", set("shell", "tty", "remote_forward", "streamlocal", "x11", "agent",
			"subsystem"), "permit_open", false,
		"journal", Obj{"rate_interval_s": 30, "rate_burst": 10000, "retention_s": 0})
	boot, seqID := B64(sum("bastion-boot")[:16]), B64(sum("bastion-seqnum-id")[:16])
	line := func(text, event string, facts Obj, seq int) Obj {
		return rec("bastion_line", "source", "warpgate", "level", "info", "line", B64([]byte(text)), "boot", boot,
			"seq", seq, "seq_id", seqID, "src_t", tNow-310, "pid", 412, "exe", "/usr/local/bin/warpgate", "uid", 997,
			"event", event, "facts", facts)
	}
	at := func(idx int, r Obj) []byte { return k.sealed(bst, idx, 1, r, ek, nil, nil) }
	ctx := func(name string, leaves ...[]byte) {
		b := make([]string, len(leaves))
		for i, x := range leaves {
			b[i] = B64(x)
		}
		g.context(name, Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(k.g1),
			"manifests": []string{B64(k.g1)}, "logs": []any{Obj{"log": bst, "leaves": b}}, "key_files": files})
	}
	ctx("leaf-bastion-wg-empty", e0)
	ctx("leaf-bastion-wg", e0, at(1, cfg))
	add := func(class, slug, desc, c string, in []byte, code string) {
		g.add(&Vector{Object: "leaf", Class: class, Slug: "bastion-wg-" + slug, Desc: desc, Context: c, Op: "append",
			Input: in, Args: held, Reason: code, Cases: []string{"V6"}})
	}

	const (
		ts  = `{"timestamp":"2026-12-15T07:28:53.166152814Z","level":"info",`
		ssh = `"target":"warpgate_protocol_ssh::server::session",`
		s   = "6cf963ab-bef1-4601-9aec-4b43645cf876"
		u   = "e930b325-d061-45de-944d-10de0444e48b"
		tg  = "78389b1e-9869-4971-8460-83da1124e7bc"
		sid = "cdc8b193-69e5-4b3d-aba4-0e7be46dcb7b"
		ch  = "02bafcab-ea69-4a73-ab07-546a5e3d344c"
	)
	b := func(x string) string { return B64([]byte(x)) }
	forward := ts + ssh + `"message":"Opening direct TCP/IP channel from 127.0.0.1:50082 to example.invalid:80",` +
		`"client_ip":"10.89.3.6","session_username":"ann","session":"` + s + `","channel":"2"}`
	forwardFacts := Obj{"session": s, "channel": 2, "orig_addr": "127.0.0.1", "orig_port": 50082,
		"target_host": "example.invalid", "target_port": 80}
	events := []struct {
		slug, text, event string
		facts             Obj
	}{
		{"login", ts + `"target":"audit","message":"Authenticated","session":"` + s + `","credentials":"public key ` +
			`(3ce17683-16ca-42a1-9c66-c6074a414eb7)","username":"ann","client_ip":"10.89.3.6","user_id":"` + u +
			`","_type":"UserAuthenticated1","related_users":"$` + u + `$"}`, "login",
			Obj{"session": s, "user": b("ann"), "user_id": u,
				"credential": b("public key (3ce17683-16ca-42a1-9c66-c6074a414eb7)"), "src": "10.89.3.6"}},
		{"target-start", ts + `"target":"audit","message":"Target session started","username":"ann","_type":` +
			`"TargetSessionStarted1","client_ip":"10.89.3.6","session_id":"` + sid + `","user_id":"` + u +
			`","target_id":"` + tg + `","related_users":"$` + u + `$","target_name":"tgt1","session":"` + s + `"}`,
			"target_start", Obj{"session": s, "session_id": sid, "target": b("tgt1"), "target_id": tg,
				"user": b("ann"), "user_id": u, "src": "10.89.3.6"}},
		{"target-end", ts + `"target":"audit","message":"Target session ended","_type":"TargetSessionEnded1",` +
			`"user_id":"` + u + `","protocol":"SSH","username":"ann","session_id":"` + sid + `","session":"` + s +
			`","session_username":"ann","target_name":"tgt1","target_id":"` + tg + `"}`, "target_end",
			Obj{"session": s, "session_id": sid, "target": b("tgt1"), "target_id": tg, "user": b("ann"),
				"user_id": u, "protocol": "SSH"}},
		{"admin-change", ts + `"target":"audit","message":"Created user","_type":"UserCreated1","client_ip":` +
			`"10.89.3.6","related_users":"$` + u + `$","user_id":"` + u + `","username":"ann"}`, "admin_change",
			Obj{"type": "UserCreated1"}},
		{"exec", ts + ssh + `"message":"Exec command","session":"` + s + `","channel":"` + ch +
			`","command":"echo hi","client_ip":"10.89.3.6","session_username":"ann"}`, "exec",
			Obj{"session": s, "channel": ch, "command": b("echo hi")}},
		{"shell", ts + ssh + `"message":"Opening shell","channel_id":"` + ch + `","client_ip":"10.89.3.6",` +
			`"session":"` + s + `","session_username":"ann"}`, "shell", Obj{"session": s, "channel": ch}},
		{"forward-request", forward, "forward_request", forwardFacts},
		{"remote-forward", ts + ssh + `"message":"Remote port forwarding requested","port":"2400","address":` +
			`"127.0.0.1","session":"` + s + `"}`, "remote_forward",
			Obj{"session": s, "listen_host": "127.0.0.1", "listen_port": 2400}},
		{"target-refused", `{"timestamp":"2026-12-15T07:29:00.907983859Z","level":"warn",` + ssh +
			`"message":"Target nope not authorized for user ann","session":"` + s + `","client_ip":"10.89.3.6"}`,
			"target_refused", Obj{"session": s}},
		{"unparsed", ts + `"target":"warpgate_protocol_ssh::client","message":"Connected","session":"` + s + `"}`,
			"unparsed", Obj{}},
	}
	for _, e := range events {
		add("valid", e.slug, "a Warpgate bastion_line read again gives its "+e.event+" event and facts",
			"leaf-bastion-wg", at(2, line(e.text, e.event, e.facts, 100)), "")
	}
	add("valid", "config", "a Warpgate bastion_config: the configuration file, the command line and RUST_LOG",
		"leaf-bastion-wg-empty", at(1, cfg), "")
	add("valid", "adapter-split", "lines the journal split, sealed in parts and counted", "leaf-bastion-wg",
		at(2, rec("adapter_event", "event", "split", "detail", Obj{"lines": 2})), "")

	// W6: a span field named target written beside the event's own; an admin can name a target "audit".
	dup := ts + `"target":"warpgate_protocol_http::catchall","message":"Created user","target":"audit",` +
		`"_type":"UserCreated1"}`
	add("valid", "dup-target-unparsed", "an entry with the member target twice, sealed as unparsed",
		"leaf-bastion-wg", at(2, line(dup, "unparsed", Obj{}, 100)), "")
	add("invalid", "dup-target", "the same entry read by its last target as an admin change", "leaf-bastion-wg",
		at(2, line(dup, "admin_change", Obj{"type": "UserCreated1"}, 100)), reason.LeafInvalid)
	// W7: both sides of a forward are the client's; " to " inside the host leaves two readings.
	two := strings.Replace(forward, "example.invalid", "a to b", 1)
	add("valid", "forward-two-readings", "a forward whose host holds the word to between spaces, sealed as unparsed", "leaf-bastion-wg",
		at(2, line(two, "unparsed", Obj{}, 100)), "")
	add("invalid", "forward-misread", "the same line read as a forward to b", "leaf-bastion-wg",
		at(2, line(two, "forward_request", forwardFacts.with("target_host", "b"), 100)), reason.LeafInvalid)
	add("invalid", "forward-other-port", "a forward_request whose port is not the line's", "leaf-bastion-wg",
		at(2, line(forward, "forward_request", forwardFacts.with("target_port", 81), 100)), reason.LeafInvalid)
	add("invalid", "level-verbose", "a Warpgate line in a record that gives an OpenSSH level", "leaf-bastion-wg",
		at(2, line(forward, "forward_request", forwardFacts, 100).with("level", "verbose")), reason.LeafInvalid)
	// The line cap (box run 2026-12-15): an exec line of exactly wgLineCap bytes whose command fills it, the
	// largest record the adapter seals, fits a leaf; one byte more is refused.
	execAt := func(n int) string {
		head := ts + ssh + `"message":"Exec command","session":"` + s + `","channel":"` + ch + `","command":"`
		tail := `","client_ip":"10.89.3.6","session_username":"ann"}`
		return head + strings.Repeat("x", n-len(head)-len(tail)) + tail
	}
	full := execAt(wgLineCap)
	cmd := full[strings.Index(full, `"command":"`)+11 : strings.Index(full, `","client_ip"`)]
	add("valid", "line-at-cap", "an exec line of exactly 8192 bytes whose command fills it, in one leaf",
		"leaf-bastion-wg", at(2, line(full, "exec", Obj{"session": s, "channel": ch, "command": b(cmd)}, 100)), "")
	add("invalid", "line-over-cap", "a Warpgate line of 8193 bytes, one more than a record may hold",
		"leaf-bastion-wg", at(2, line(execAt(wgLineCap+1), "unparsed", Obj{}, 100)), reason.SizeExceeded)
	add("invalid", "openssh-line", "an OpenSSH line in a Warpgate bastion log", "leaf-bastion-wg",
		at(2, line("User child is on pid 88", "child", Obj{"child": 88}, 100).with("source", "openssh",
			"level", "verbose")), reason.LeafInvalid)
}
