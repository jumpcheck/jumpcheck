package vecgen

import (
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// tpLineCap is section 10.9's Teleport line limit (Warpgate's), written here from the text.
const tpLineCap = 8192

// teleportVectors: the Teleport part of the bastion log of section 10.9 (case V7). One adapter log `bst-tp`: an epoch
// leaf, its bastion_config, then the lines. The line texts are Teleport v18.11.10's JSON process log in the forms the
// spike measured (evidence/2026-12-15-teleport-log-spike.txt), plus the red team's (T7, T9, T11, T16).
func (k *leafKit) teleportVectors() {
	g, f := k.g, k.f
	const bst = "bst-tp"
	ek := epochKey(bst, 1)
	held := Obj{"keystore": set(k.audit.Name)}
	e0 := Enc(k.epochLeaf(bst, 0, 1))
	files := []any{Obj{"log": bst, "epoch": 1, "file": B64(k.keyFile(bst, 1, bst, ek))}}
	const node = "fc1ac304-743a-47da-9c10-16f8d1fc6393"
	cfgText := []byte("version: v3\nteleport:\n  data_dir: /var/lib/teleport\n  log:\n    output: stderr\n" +
		"    severity: INFO\n    format:\n      output: json\nauth_service:\n  enabled: true\nproxy_service:\n" +
		"  enabled: true\nssh_service:\n  enabled: true\n" +
		"# ExecStart: /usr/local/bin/teleport start -c /etc/teleport.yaml\n# TELEPORT_*: none\n")
	cfg := rec("bastion_config", "source", "teleport", "version", "Teleport v18.11.10", "config", B64(cfgText),
		"digest", Digest(cfgText), "allows", set("shell", "tty", "remote_forward", "streamlocal", "x11", "agent",
			"subsystem"), "permit_open", false,
		"journal", Obj{"rate_interval_s": 30, "rate_burst": 10000, "retention_s": 0},
		"services", set("auth", "proxy", "ssh"), "host_uuid", node, "recording_mode", "node",
		"proxy_protocol", "unspecified")
	boot, seqID := B64(sum("bastion-boot")[:16]), B64(sum("bastion-seqnum-id")[:16])
	line := func(text, event string, facts Obj, seq int) Obj {
		return rec("bastion_line", "source", "teleport", "level", "info", "line", B64([]byte(text)), "boot", boot,
			"seq", seq, "seq_id", seqID, "src_t", tNow-310, "pid", 512, "exe", "/usr/local/bin/teleport", "uid", 0,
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
	ctx("leaf-bastion-tp-empty", e0)
	ctx("leaf-bastion-tp", e0, at(1, cfg))
	add := func(class, slug, desc, c string, in []byte, code string) {
		g.add(&Vector{Object: "leaf", Class: class, Slug: "bastion-tp-" + slug, Desc: desc, Context: c, Op: "append",
			Input: in, Args: held, Reason: code, Cases: []string{"V7"}})
	}

	const (
		head = `{"timestamp":"2026-12-15T17:14:59Z","level":"info","caller":"events/emitter.go:293",` +
			`"message":"emitting audit event",`
		sid = "06fa1e8b-0479-4b15-9729-ea6e8a487187"
		uid = "5215ff58-8c06-40a9-9c6b-82a5a90e0540"
		who = `"user":"ann","login":"root","user_kind":1,"server_id":"` + node +
			`","server_hostname":"spike-node","sid":"` + sid + `"`
	)
	audit := func(event, fields string) string {
		return head + `"event_type":"` + event + `","fields":{"event":"` + event + `","uid":"` + uid + `",` +
			fields + `}}`
	}
	b := func(x string) string { return B64([]byte(x)) }
	sess := Obj{"sid": sid, "user": b("ann"), "login": b("root"), "node": b("spike-node"), "node_id": node}
	fwd := audit("port.local", `"code":"T3003I","user":"ann","login":"root","addr":"127.0.0.1:3080",`+
		`"addr.remote":"127.0.0.1:35406","success":true`)
	fwdFacts := Obj{"code": "T3003I", "user": b("ann"), "login": b("root"), "src": "127.0.0.1:35406",
		"target_host": "127.0.0.1", "target_port": 3080, "success": true}
	execLine := audit("exec", `"code":"T3002I",`+who+`,"command":"echo hi","exitCode":"0"`)
	execFacts := sess.with("command", b("echo hi"), "exit", "0")
	events := []struct {
		slug, text, event string
		facts             Obj
	}{
		{"session-start", audit("session.start", `"code":"T2000I",`+who+`,"addr.remote":"127.0.0.1:35388",`+
			`"proto":"ssh","initial_command":["echo hi"]`), "session_start",
			sess.with("src", "127.0.0.1:35388", "proto", "ssh", "command", b(`["echo hi"]`))},
		{"exec", execLine, "exec", execFacts},
		{"session-end", audit("session.end", `"code":"T2004I",`+who+`,"interactive":true`), "session_end",
			sess.with("interactive", true)},
		{"session-data-scp", audit("session.data", `"code":"T2006I","sid":"","server_id":"`+node+
			`","rx":4418,"tx":5344`), "session_data", Obj{"node_id": node, "rx": 4418, "tx": 5344}},
		{"forward-local", fwd, "forward_local", fwdFacts},
		{"forward-denied", audit("port", `"code":"T3003E","user":"ann","login":"root","addr":"[2001:db8::1]:22",`+
			`"addr.remote":"10.0.0.9:5000","success":false`), "forward_denied",
			Obj{"code": "T3003E", "user": b("ann"), "login": b("root"), "src": "10.0.0.9:5000",
				"target_host": "2001:db8::1", "target_port": 22, "success": false}},
		{"forward-failed", `{"timestamp":"2026-12-15T17:15:10Z","level":"error","caller":"regular/sshserver.go:1707",` +
			`"message":"Forwarding data via direct-tcpip channel failed","component":"node","remote_addr":` +
			`"127.0.0.1:35416","login":"root","teleport_user":"ann","id":5,"error":"x"}`, "forward_failed",
			Obj{"user": b("ann"), "login": b("root"), "src": "127.0.0.1:35416"}},
		{"admin-change", audit("user.create", `"code":"T1002I","name":"ann","user":"`+node+`.spike","user_kind":3`),
			"admin_change", Obj{"type": "user.create", "code": "T1002I", "name": b("ann"),
				"actor": b(node + ".spike"), "actor_kind": 3}},
		{"audit-lost", `{"timestamp":"t","level":"error","caller":"regular/sshserver.go:2636","message":` +
			`"Failed to emit event","code":"T3003S","error":"x"}`, "audit_lost", Obj{"code": "T3003S"}},
		{"unparsed", audit("sftp_summary", `"code":"TS021I"`), "unparsed", Obj{}},
	}
	for _, e := range events {
		add("valid", e.slug, "a Teleport bastion_line read again gives its "+e.event+" event and facts",
			"leaf-bastion-tp", at(2, line(e.text, e.event, e.facts, 100)), "")
	}
	add("valid", "config", "a Teleport bastion_config with the services, host id, recording mode and proxy protocol",
		"leaf-bastion-tp-empty", at(1, cfg), "")
	noHost := cfg.clone()
	delete(noHost, "host_uuid")
	add("invalid", "config-no-host", "a Teleport bastion_config without host_uuid", "leaf-bastion-tp-empty",
		at(1, noHost), reason.LeafInvalid)
	for _, ev := range []string{"duplicate", "uid_conflict", "audit_cut"} {
		add("valid", "adapter-"+strings.ReplaceAll(ev, "_", "-"), "an adapter_event counting "+ev+" lines",
			"leaf-bastion-tp", at(2, rec("adapter_event", "event", ev, "detail", Obj{"lines": 2})), "")
	}
	add("valid", "adapter-level-gap", "a window in which the debug service did not read INFO", "leaf-bastion-tp",
		at(2, rec("adapter_event", "event", "level_gap", "detail", Obj{"from_t": tNow - 400, "to_t": tNow - 340})), "")

	// T16: a line that repeats a member is unparsed, never read by its first or last value.
	dup := `{"timestamp":"t","level":"info","caller":"debug/handlers.go:77","message":"Changed log level.",` +
		`"component":"a","component":"b","old":"INFO","new":"WARN"}`
	add("valid", "dup-member-unparsed", "a line with the member component twice, sealed as unparsed",
		"leaf-bastion-tp", at(2, line(dup, "unparsed", Obj{}, 100)), "")
	// T11: a command array keeps its element boundaries; an event code not measured is not read.
	add("invalid", "command-joined", "a session_start whose command joins the array's elements", "leaf-bastion-tp",
		at(2, line(audit("session.start", `"code":"T2000I",`+who+`,"addr.remote":"127.0.0.1:1","proto":"ssh",`+
			`"initial_command":["echo","hi"]`), "session_start", sess.with("src", "127.0.0.1:1", "proto", "ssh",
			"command", b(`["echo hi"]`)), 100)), reason.LeafInvalid)
	add("invalid", "code-unmeasured", "an exec of a code not measured, read as exec", "leaf-bastion-tp",
		at(2, line(strings.Replace(execLine, "T3002I", "T3002W", 1), "exec", execFacts, 100)), reason.LeafInvalid)
	// T9d: a bare IPv6 host has two readings.
	bare := strings.Replace(fwd, `"addr":"127.0.0.1:3080"`, `"addr":"2001:db8::1:22"`, 1)
	add("invalid", "forward-bare-ipv6", "a forward to a bare IPv6 host read as host 2001:db8::1 port 22",
		"leaf-bastion-tp", at(2, line(bare, "forward_local", fwdFacts.with("target_host", "2001:db8::1",
			"target_port", 22), 100)), reason.LeafInvalid)
	add("invalid", "exec-other-command", "an exec whose command is not the line's", "leaf-bastion-tp",
		at(2, line(execLine, "exec", execFacts.with("command", b("echo bye")), 100)), reason.LeafInvalid)
	add("invalid", "level-verbose", "a Teleport line in a record that gives an OpenSSH level", "leaf-bastion-tp",
		at(2, line(execLine, "exec", execFacts, 100).with("level", "verbose")), reason.LeafInvalid)
	add("invalid", "warpgate-line", "a Warpgate line in a Teleport bastion log", "leaf-bastion-tp",
		at(2, line(`{"timestamp":"t","level":"info","target":"x","message":"y"}`, "unparsed", Obj{}, 100).with(
			"source", "warpgate")), reason.LeafInvalid)

	// The line cap: an exec line of exactly tpLineCap bytes whose command fills it fits a leaf; one more is refused.
	execAt := func(n int) string {
		pre := head + `"event_type":"exec","fields":{"event":"exec","uid":"` + uid + `","code":"T3002I",` + who +
			`,"exitCode":"0","command":"`
		return pre + strings.Repeat("y", n-len(pre)-3) + `"}}`
	}
	full := execAt(tpLineCap)
	cmd := full[strings.Index(full, `"command":"`)+11 : len(full)-3]
	add("valid", "line-at-cap", "an exec line of exactly 8192 bytes whose command fills it, in one leaf",
		"leaf-bastion-tp", at(2, line(full, "exec", sess.with("command", b(cmd), "exit", "0"), 100)), "")
	add("invalid", "line-over-cap", "a Teleport line of 8193 bytes, one more than a record may hold",
		"leaf-bastion-tp", at(2, line(execAt(tpLineCap+1), "unparsed", Obj{}, 100)), reason.SizeExceeded)
}
