package vecgen

import (
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// bastionEntry is a topology `bastions` entry for fleet f's adapter bst-ovh, and its log key (J13).
func (g *Gen) bastionEntry(f *fleet) (Obj, *Key) {
	k := g.kr.Ed("log-"+f.name+"-bst-ovh", "log")
	return Obj{"id": "bst-ovh", "source": "openssh", "log_vkey": VKey(f.origin+"/bst-ovh", 0x01, k.Pub)}, k
}

// bastionVectors: the bastion log of section 10.9 (J13, case V5). One adapter log `bst-ovh`: an epoch leaf without
// state, then its bastion_config, then the lines. The line texts are the real sshd 9.2 output of the second spike
// (evidence/2026-12-13-openssh-log-spike2.txt), plus constructed forms for the reading rules.
func (k *leafKit) bastionVectors() {
	g, f := k.g, k.f
	const bst = "bst-ovh"
	ek := epochKey(bst, 1)
	held := Obj{"keystore": set(k.audit.Name)}
	e0 := Enc(k.epochLeaf(bst, 0, 1))
	files := []any{Obj{"log": bst, "epoch": 1, "file": B64(k.keyFile(bst, 1, bst, ek))}}
	cfgText := []byte("port 2222\nloglevel DEBUG1\nallowtcpforwarding yes\npermitopen 127.0.0.1:2300\npermittty yes\n")
	cfg := rec("bastion_config", "source", "openssh", "version", "OpenSSH_9.2p1 Debian-2+deb12u7", "config", B64(cfgText),
		"digest", Digest(cfgText), "allows", set("shell", "tty"), "permit_open", true,
		"journal", Obj{"rate_interval_s": 30, "rate_burst": 10000, "retention_s": 0})
	boot, seqID := B64(sum("bastion-boot")[:16]), B64(sum("bastion-seqnum-id")[:16])
	line := func(level, text, event string, facts Obj, seq int) Obj {
		return rec("bastion_line", "source", "openssh", "level", level, "line", B64([]byte(text)), "boot", boot,
			"seq", seq, "seq_id", seqID, "src_t", tNow-310, "pid", 88, "exe", "/usr/sbin/sshd", "uid", 0,
			"event", event, "facts", facts)
	}
	at := func(idx int, r Obj) []byte { return k.sealed(bst, idx, 1, r, ek, nil, nil) }
	first := line("debug1", "User child is on pid 88", "child", Obj{"child": 88}, 100)
	ctx := func(name string, leaves ...[]byte) {
		var ls []any
		if len(leaves) > 0 {
			b := make([]string, len(leaves))
			for i, x := range leaves {
				b[i] = B64(x)
			}
			ls = []any{Obj{"log": bst, "leaves": b}}
		}
		g.context(name, Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(k.g1),
			"manifests": []string{B64(k.g1)}, "logs": ls, "key_files": files})
	}
	ctx("leaf-bastion-none")
	ctx("leaf-bastion-empty", e0)
	ctx("leaf-bastion", e0, at(1, cfg))
	ctx("leaf-bastion-line", e0, at(1, cfg), at(2, first))
	add := func(class, slug, desc, c string, in []byte, code string) {
		g.add(&Vector{Object: "leaf", Class: class, Slug: "bastion-" + slug, Desc: desc, Context: c, Op: "append",
			Input: in, Args: held, Reason: code, Cases: []string{"V5"}})
	}

	fpA, fpC := "SHA256:Am91gJZIJsM74Q6ouVGy0yVB5+tgdvCno7vLTNYJxus", "SHA256:Ro6PBsszm83hsA8fAIDn0jqvl3bykHjJmsydCtspamQ"
	login := "Accepted publickey for alice from 127.0.0.1 port 50898 ssh2: ED25519-CERT " + fpA +
		" ID cert-id-alice@vendor (serial 7) CA ED25519 " + fpC
	loginFacts := Obj{"method": "publickey", "user": B64([]byte("alice")), "src": "127.0.0.1", "src_port": 50898,
		"key_fp": fpA, "cert_id": B64([]byte("cert-id-alice@vendor")), "serial": 7, "ca_fp": fpC}
	events := []struct {
		slug, level, text, event string
		facts                    Obj
	}{
		{"login", "verbose", login, "login", loginFacts},
		{"child", "verbose", "User child is on pid 88", "child", Obj{"child": 88}},
		{"forward-refused", "verbose", "Received request from 127.0.0.1 port 50900 to connect to host 127.0.0.1 " +
			"port 2222, but the request was denied.", "forward_refused",
			Obj{"src": "127.0.0.1", "src_port": 50900, "target_host": "127.0.0.1", "target_port": 2222}},
		{"forward-request", "debug1", "debug1: server_request_direct_tcpip: originator 127.0.0.1 port 65535, " +
			"target 127.0.0.1 port 2300", "forward_request", Obj{"target_host": "127.0.0.1", "target_port": 2300}},
		{"forward-ok", "debug1", "debug1: channel 0: connected to 127.0.0.1 port 2300", "forward_ok",
			Obj{"channel": 0, "target_host": "127.0.0.1", "target_port": 2300}},
		{"transferred", "verbose", "Transferred: sent 3640, received 4116 bytes", "transferred",
			Obj{"sent": 3640, "received": 4116}},
		{"close", "verbose", "Connection closed by 127.0.0.1 port 33808", "close",
			Obj{"src": "127.0.0.1", "src_port": 33808}},
		{"unparsed", "verbose", "Server listening on 127.0.0.1 port 2222.", "unparsed", Obj{}},
	}
	for _, e := range events {
		add("valid", e.slug, "a bastion_line read again gives its "+e.event+" event and facts", "leaf-bastion",
			at(2, line(e.level, e.text, e.event, e.facts, 100)), "")
	}
	add("valid", "config", "the first record after the epoch leaf: the bastion's effective configuration",
		"leaf-bastion-empty", at(1, cfg), "")
	add("valid", "config-every-allows", "a configuration that allows every channel without a logged target",
		"leaf-bastion-empty", at(1, cfg.with("allows", set("shell", "tty", "remote_forward", "streamlocal", "tunnel",
			"x11", "agent"))), "")
	add("valid", "adapter-start", "the adapter's start, right after the configuration it read", "leaf-bastion",
		at(2, rec("adapter_event", "event", "start", "detail", Obj{"pid": 311})), "")
	add("valid", "adapter-preauth", "pre-authentication lines as counts, never as lines", "leaf-bastion-line",
		at(3, rec("adapter_event", "event", "preauth", "detail", Obj{"invalid_user": 4, "failed": 12, "closed": 9,
			"other": 30})), "")
	add("valid", "adapter-low-level", "lines of a connection below VERBOSE, counted and not sealed", "leaf-bastion-line",
		at(3, rec("adapter_event", "event", "low_level", "detail", Obj{"lines": 3})), "")
	add("valid", "seq-rises", "the next line of the same boot", "leaf-bastion-line",
		at(3, line("verbose", "Transferred: sent 1, received 2 bytes", "transferred", Obj{"sent": 1, "received": 2},
			101)), "")
	add("valid", "epoch-leaf", "a bastion log's epoch leaf carries no state", "leaf-bastion-none", e0, "")

	// The end decides: a certificate id that imitates sshd's tail is part of the id (spike 2, R4).
	crafted := "Accepted publickey for alice from 127.0.0.1 port 1 ssh2: ED25519-CERT " + fpA +
		" ID z from 192.0.2.9 port 9 (serial 7) CA ED25519 " + fpC
	craftedFacts := Obj{"method": "publickey", "user": B64([]byte("alice")), "src": "127.0.0.1", "src_port": 1,
		"key_fp": fpA, "cert_id": B64([]byte("z from 192.0.2.9 port 9")), "serial": 7, "ca_fp": fpC}
	add("valid", "crafted-cert-id", "a certificate id that imitates a source address stays in cert_id", "leaf-bastion",
		at(2, line("verbose", crafted, "login", craftedFacts, 100)), "")
	add("invalid", "crafted-cert-id-misread", "the same line with the imitated address as src", "leaf-bastion",
		at(2, line("verbose", crafted, "login", craftedFacts.with("src", "192.0.2.9", "src_port", 9), 100)),
		reason.LeafInvalid)

	cut := "Accepted publickey for alice from 127.0.0.1 port 1 ssh2: ED25519-CERT " + fpA + " ID long-"
	cut += strings.Repeat("k", 500-len(cut))
	add("valid", "cut-line-unparsed", "a line of 500 bytes, cut by sshd, sealed as unparsed", "leaf-bastion",
		at(2, line("verbose", cut, "unparsed", Obj{}, 100)), "")
	add("invalid", "cut-line-as-login", "the cut line labelled login", "leaf-bastion",
		at(2, line("verbose", cut, "login", Obj{"method": "publickey", "user": B64([]byte("alice")),
			"src": "127.0.0.1", "src_port": 1}, 100)), reason.LeafInvalid)
	add("invalid", "parsed-as-unparsed", "a line that reads as an event, labelled unparsed", "leaf-bastion",
		at(2, line("verbose", login, "unparsed", Obj{}, 100)), reason.LeafInvalid)
	add("invalid", "facts-extra", "a login whose facts add a member the line does not give", "leaf-bastion",
		at(2, line("verbose", login, "login", loginFacts.with("session", "s-1"), 100)), reason.LeafInvalid)
	add("invalid", "facts-other-port", "a forward_ok whose port is not the line's", "leaf-bastion",
		at(2, line("debug1", "debug1: channel 0: connected to 127.0.0.1 port 2300", "forward_ok",
			Obj{"channel": 0, "target_host": "127.0.0.1", "target_port": 2301}, 100)), reason.LeafInvalid)
	add("invalid", "event-above-level", "a forward_ok line in a record that says verbose", "leaf-bastion",
		at(2, line("verbose", "debug1: channel 0: connected to 127.0.0.1 port 2300", "forward_ok",
			Obj{"channel": 0, "target_host": "127.0.0.1", "target_port": 2300}, 100)), reason.LeafInvalid)
	add("invalid", "seq-repeated", "a line with the sequence number of the line before it", "leaf-bastion-line",
		at(3, line("verbose", "Transferred: sent 1, received 2 bytes", "transferred", Obj{"sent": 1, "received": 2},
			100)), reason.LeafInvalid)
	add("invalid", "line-before-config", "a line before the log's first bastion_config", "leaf-bastion-empty",
		at(1, first), reason.LeafInvalid)
	add("invalid", "config-digest", "a bastion_config whose digest is not its config's", "leaf-bastion-empty",
		at(1, cfg.with("digest", Digest([]byte("other")))), reason.LeafInvalid)
	add("invalid", "start-not-after-config", "an adapter start that does not follow a bastion_config",
		"leaf-bastion-line", at(3, rec("adapter_event", "event", "start", "detail", Obj{"pid": 311})), reason.LeafInvalid)
	add("invalid", "node-kind", "a node_event in a bastion log", "leaf-bastion",
		at(2, rec("node_event", "event", "start", "detail", Obj{"pid": 1})), reason.LeafInvalid)
	add("invalid", "epoch-leaf-with-state", "a bastion log's epoch leaf that carries a state", "leaf-bastion-none",
		Enc(k.epochLeaf(bst, 0, 1).with("state", leafState())), reason.LeafInvalid)
	g.add(&Vector{Object: "leaf", Class: "invalid", Slug: "bastion-line-in-node-log",
		Desc: "a bastion_line in a node log", Context: "leaf-a", Op: "append", Args: held, Reason: reason.LeafInvalid,
		Input: k.sealed("node-1", 1, 1, line("verbose", login, "login", loginFacts, 100), epochKey("node-1", 1), nil, nil),
		Cases: []string{"V5"}})
}

// bastionDemoRecords are the records of the demo bundle's bastion log after its epoch leaf (DemoOpts.BastionLog):
// the configuration and the adapter's start, a connection at debug1 with its forward, one at verbose with a refused
// forward, then the journal's drop count and the pre-authentication counts. Lines are spike 2's (OpenSSH 9.2).
func bastionDemoRecords(t0 int64) []Obj {
	cfgText := []byte("port 2222\nloglevel VERBOSE\nallowtcpforwarding yes\npermitopen 127.0.0.1:2300\n" +
		"permittty yes\nmatch user dbg\n  loglevel DEBUG1\n")
	boot, seqID := B64(sum("bastion-boot")[:16]), B64(sum("bastion-seqnum-id")[:16])
	fpA, fpC := "SHA256:Am91gJZIJsM74Q6ouVGy0yVB5+tgdvCno7vLTNYJxus", "SHA256:Ro6PBsszm83hsA8fAIDn0jqvl3bykHjJmsydCtspamQ"
	login := func(user string, port int) (string, Obj) {
		return "Accepted publickey for " + user + " from 127.0.0.1 port " + itoa(port) + " ssh2: ED25519-CERT " + fpA +
				" ID cert-id-" + user + "@vendor (serial 7) CA ED25519 " + fpC,
			Obj{"method": "publickey", "user": B64([]byte(user)), "src": "127.0.0.1", "src_port": port, "key_fp": fpA,
				"cert_id": B64([]byte("cert-id-" + user + "@vendor")), "serial": 7, "ca_fp": fpC}
	}
	var out []Obj
	t := t0
	next := func(r Obj) {
		out = append(out, r.with("t", t))
		t++
	}
	seq := 100
	line := func(level string, pid int, text, event string, facts Obj) {
		next(rec("bastion_line", "source", "openssh", "level", level, "line", B64([]byte(text)), "boot", boot,
			"seq", seq, "seq_id", seqID, "src_t", t-1, "pid", pid, "exe", "/usr/sbin/sshd", "uid", 0, "event", event,
			"facts", facts))
		seq++
	}
	next(rec("bastion_config", "source", "openssh", "version", "OpenSSH_9.2p1 Debian-2+deb12u7", "config", B64(cfgText),
		"digest", Digest(cfgText), "allows", set("shell", "tty"), "permit_open", true,
		"journal", Obj{"rate_interval_s": 30, "rate_burst": 10000, "retention_s": 0}))
	next(rec("adapter_event", "event", "start", "detail", Obj{"pid": 311}))
	text, facts := login("dbg", 50898)
	line("debug1", 87, text, "login", facts)
	line("debug1", 87, "User child is on pid 88", "child", Obj{"child": 88})
	line("debug1", 88, "debug1: server_request_direct_tcpip: originator 127.0.0.1 port 65535, target 127.0.0.1 port 2300",
		"forward_request", Obj{"target_host": "127.0.0.1", "target_port": 2300})
	line("debug1", 88, "debug1: channel 0: connected to 127.0.0.1 port 2300", "forward_ok",
		Obj{"channel": 0, "target_host": "127.0.0.1", "target_port": 2300})
	line("debug1", 88, "Connection closed by 127.0.0.1 port 50898", "close", Obj{"src": "127.0.0.1", "src_port": 50898})
	line("debug1", 88, "Transferred: sent 3640, received 4116 bytes", "transferred", Obj{"sent": 3640, "received": 4116})
	text, facts = login("alice", 50900)
	line("verbose", 91, text, "login", facts)
	line("verbose", 91, "User child is on pid 92", "child", Obj{"child": 92})
	line("verbose", 92, "Received request from 127.0.0.1 port 50900 to connect to host 127.0.0.1 port 2222, but the "+
		"request was denied.", "forward_refused", Obj{"src": "127.0.0.1", "src_port": 50900, "target_host": "127.0.0.1",
		"target_port": 2222})
	line("verbose", 92, "Connection closed by 127.0.0.1 port 50900", "close", Obj{"src": "127.0.0.1", "src_port": 50900})
	next(rec("adapter_event", "event", "suppressed", "detail", Obj{"count": 51}))
	next(rec("adapter_event", "event", "low_level", "detail", Obj{"lines": 3}))
	next(rec("adapter_event", "event", "preauth", "detail", Obj{"invalid_user": 4, "failed": 12, "closed": 9, "other": 30}))
	return out
}
