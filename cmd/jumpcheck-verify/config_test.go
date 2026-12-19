package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
	"golang.org/x/crypto/ssh"
)

// H1: config writes a block per group and per member from the verified demo topology. With no member reachable the
// configuration is still written, without keys, and the exit status says so (3); a wrong pin writes nothing (1).
func TestConfigFromTheDemoTopology(t *testing.T) {
	dir := filepath.Join("..", "..", "demo", "auditor-bundle")
	old := collectKey
	defer func() { collectKey = old }()
	collectKey = func(string, time.Duration) (ssh.PublicKey, error) { return nil, errors.New("connection refused") }
	out := t.TempDir()
	var so, se bytes.Buffer
	code := run([]string{"config", "-genesis", vecgen.DemoGenesis(), "-now", "1", "-out", out, dir}, &so, &se)
	if code != 3 {
		t.Fatalf("exit %d, want 3: %s%s", code, so.String(), se.String())
	}
	cfg, err := os.ReadFile(filepath.Join(out, "config"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Host jc-", "HostKeyAlias jc-", "StrictHostKeyChecking yes", " connect -timeout 3s "} {
		if !strings.Contains(string(cfg), want) {
			t.Errorf("config lacks %q:\n%s", want, cfg)
		}
	}
	if !strings.Contains(se.String(), "no pinned host key for node-1") {
		t.Errorf("stderr does not name the missing member: %s", se.String())
	}
	other := t.TempDir()
	bad := "sha256:" + strings.Repeat("0", 64)
	if code := run([]string{"config", "-genesis", bad, "-out", other, dir}, &so, &se); code != 1 {
		t.Fatalf("wrong pin: exit %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(other, "config")); err == nil {
		t.Fatal("a configuration was written from a fleet directory that does not verify")
	}
}

// sshServer answers SSH key exchanges with its own host key and accepts no one; enough for key collection and for a
// client to check the host key it is shown.
func sshServer(t *testing.T) (string, ssh.Signer, func()) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(s)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.Prohibited, "test")
				}
				sc.Close()
			}()
		}
	}()
	return ln.Addr().String(), s, func() { ln.Close() }
}

// H1: with one member of a group killed, a new connection through the generated configuration reaches a sibling
// within 10 s and the sibling's host key passes the generated known_hosts. A member presenting a key the topology does
// not pin never gets into known_hosts.
func TestFailoverToASiblingWithinTenSeconds(t *testing.T) {
	a1, s1, stop1 := sshServer(t)
	a2, s2, stop2 := sshServer(t)
	defer stop2()
	a3, _, stop3 := sshServer(t)
	defer stop3()
	_, liar, _ := ed25519.GenerateKey(rand.Reader)
	ls, _ := ssh.NewSignerFromKey(liar)
	topo := &objects.Topology{Serial: 4, Members: []objects.Member{
		{Node: "node-1", Group: "edge", HostKey: ssh.FingerprintSHA256(s1.PublicKey()), Listen: []string{a1}},
		{Node: "node-2", Group: "edge", HostKey: ssh.FingerprintSHA256(s2.PublicKey()), Listen: []string{a2}},
		{Node: "node-3", Group: "edge", HostKey: ssh.FingerprintSHA256(ls.PublicKey()), Listen: []string{a3}},
	}}
	keys, missing := collectKeys(topo.Members, time.Second)
	if len(keys) != 2 || len(missing) != 1 || !strings.Contains(missing[0], "node-3") {
		t.Fatalf("keys %d, missing %v: want node-1 and node-2 kept and node-3 refused", len(keys), missing)
	}
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	cfg, khText := renderConfig(topo, keys, "/usr/local/bin/jumpcheck-verify", kh)
	if err := os.WriteFile(kh, []byte(khText), 0o600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "Host jc-edge\n") || !strings.Contains(cfg, "connect -timeout 3s "+a1+" "+a2+" "+a3+"\n") {
		t.Fatalf("group block:\n%s", cfg)
	}
	stop1() // node-1 dies; it is first in the group's order
	// OpenSSH's check, as StrictHostKeyChecking yes with HostKeyAlias jc-edge: some line for jc-edge carries the key.
	check := func(k ssh.PublicKey) error {
		rest := []byte(khText)
		for len(rest) > 0 {
			_, hosts, key, _, r, err := ssh.ParseKnownHosts(rest)
			if err != nil {
				return err
			}
			rest = r
			if len(hosts) == 1 && hosts[0] == "jc-edge" && bytes.Equal(key.Marshal(), k.Marshal()) {
				return nil
			}
		}
		return errors.New("host key not in known_hosts")
	}
	start := time.Now()
	c, err := dialFirst(t.Context(), []string{a1, a2, a3}, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	hs := func(c net.Conn) error {
		_, _, _, err := ssh.NewClientConn(c, "jc-edge", &ssh.ClientConfig{
			User: "u", Timeout: 5 * time.Second,
			HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { return check(k) },
		})
		return err
	}
	if err := hs(c); err != nil {
		t.Fatalf("handshake with the sibling: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("reached a sibling after %s, want within 10 s", d)
	}
	c3, err := net.Dial("tcp", a3)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	if err := hs(c3); err == nil || !strings.Contains(err.Error(), "not in known_hosts") {
		t.Fatalf("node-3's unpinned key passed the host check: %v", err)
	}
}

// The connect helper refuses anything but literal targets, so nothing from a configuration file can smuggle options.
func TestConnectTakesTargetsOnly(t *testing.T) {
	var so, se bytes.Buffer
	for _, bad := range []string{"-oProxyCommand=x", "host.example:22", "10.0.0.1", "10.0.0.1:022"} {
		if code := runConnect([]string{"--", bad}, strings.NewReader(""), &so, &se); code != 2 {
			t.Errorf("%q: exit %d, want 2", bad, code)
		}
	}
}
