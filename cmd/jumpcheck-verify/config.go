package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"golang.org/x/crypto/ssh"
)

// The client configuration for hop groups (H1, docs/decisions/2026-12-12-h1-hop-group-client-config.md):
//
//	jumpcheck-verify config -genesis sha256:<hex> [-now UNIX] -out DIR FLEETDIR
//	jumpcheck-verify connect [-timeout 3s] TARGET...
//
// config verifies the fleet directory from the pinned genesis, takes the newest topology in force, collects each
// member's host key over SSH and keeps only keys whose fingerprint the topology pins (D3), then writes DIR/config and
// DIR/known_hosts for plain OpenSSH (Include DIR/config). Every group gets a Host block "jc-<group>" whose
// ProxyCommand is connect over the group's pinned listen addresses (D2), and every member one "jc-<group>-<node>"
// over its own. Everything written is a fixed string built from validated ids and literal targets (CVE-2023-51385).
// Exit status: 0 written with every member's key, 3 written with some keys missing (those members fail the host key
// check until config runs again), 1 the fleet directory does not verify or has no topology in force, 2 usage or I/O.
//
// connect dials the targets in order, each with the timeout, and splices the first that answers to stdin and
// stdout; OpenSSH does the SSH over it. Exit status 0 when the connection closes, 1 when no target answers.

const configUsage = "usage: jumpcheck-verify config -genesis sha256:<hex> [-now UNIX] -out DIR FLEETDIR\n" +
	"       jumpcheck-verify connect [-timeout 3s] TARGET..."

// collectKey returns the host key a target presents in an SSH key exchange; it does not authenticate. A variable so
// tests can stand in for the network.
var collectKey = func(target string, timeout time.Duration) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	errHave := errors.New("have the key")
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * timeout))
	_, _, _, err = ssh.NewClientConn(conn, target, &ssh.ClientConfig{
		User: "jumpcheck-keyscan",
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return errHave
		},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384,
			ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
	})
	if got != nil {
		return got, nil
	}
	return nil, err
}

func runConfig(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	fs.SetOutput(errOut)
	genesis := fs.String("genesis", "", "the fleet's genesis digest, pinned out of band (sha256:<hex>)")
	nowF := fs.Int64("now", 0, "judge the topology at this unix time instead of the clock")
	dst := fs.String("out", "", "the directory to write config and known_hosts to")
	timeout := fs.Duration("timeout", 3*time.Second, "connect timeout per member when collecting host keys")
	if fs.Parse(args) != nil || fs.NArg() != 1 || *genesis == "" || *dst == "" {
		fmt.Fprintln(errOut, configUsage)
		return 2
	}
	now := *nowF
	if now == 0 {
		now = time.Now().Unix()
	}
	_, _, topo, err := objects.VerifyFleetDir(os.DirFS(fs.Arg(0)), *genesis)
	if err != nil {
		fmt.Fprintf(errOut, "jumpcheck-verify: the fleet directory does not verify, so no configuration is written: %v\n"+
			"Check that -genesis is the digest pinned for this fleet.\n", err)
		return 1
	}
	if topo == nil {
		fmt.Fprintln(errOut, "jumpcheck-verify: the fleet directory has no topology: there are no hop groups to configure")
		return 1
	}
	if na, ok := topo.V.Get("not_after"); !ok || int64(na.Num) <= now {
		fmt.Fprintf(errOut, "jumpcheck-verify: topology serial %d is no longer in force: ask the fleet's topology "+
			"holders for the next one, then run config again\n", topo.Serial)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(errOut, "jumpcheck-verify: cannot find this program's own path for ProxyCommand: %v\n", err)
		return 2
	}
	keys, missing := collectKeys(topo.Members, *timeout)
	abs, err := filepath.Abs(*dst)
	if err != nil {
		fmt.Fprintf(errOut, "jumpcheck-verify: %v\n", err)
		return 2
	}
	cfg, kh := renderConfig(topo, keys, exe, filepath.Join(abs, "known_hosts"))
	if err := os.MkdirAll(abs, 0o700); err != nil {
		fmt.Fprintf(errOut, "jumpcheck-verify: %v\n", err)
		return 2
	}
	for name, b := range map[string]string{"known_hosts": kh, "config": cfg} {
		if err := writeAtomic(filepath.Join(abs, name), []byte(b)); err != nil {
			fmt.Fprintf(errOut, "jumpcheck-verify: writing %s: %v\n", name, err)
			return 2
		}
	}
	fmt.Fprintf(out, "Wrote %s and %s from topology serial %d: %d groups, %d members.\n",
		filepath.Join(abs, "config"), filepath.Join(abs, "known_hosts"), topo.Serial, len(groupsOf(topo.Members)),
		len(topo.Members))
	fmt.Fprintf(out, "Add this line at the top of your ~/.ssh/config: Include %s\n", sshQuote(filepath.Join(abs, "config")))
	if len(missing) > 0 {
		for _, m := range missing {
			fmt.Fprintf(errOut, "jumpcheck-verify: %s\n", m)
		}
		fmt.Fprintln(errOut, "Members without a key fail OpenSSH's host key check; run config again when they answer.")
		return 3
	}
	return 0
}

// collectKeys asks every member, in parallel, for its host key and keeps the first key whose fingerprint the topology
// pins for that member. A key the topology does not pin is never kept.
func collectKeys(members []objects.Member, timeout time.Duration) (map[string]ssh.PublicKey, []string) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	keys := map[string]ssh.PublicKey{}
	var missing []string
	for _, m := range members {
		wg.Add(1)
		go func(m objects.Member) {
			defer wg.Done()
			why := "no listen address answered"
			for _, t := range m.Listen {
				k, err := collectKey(t, timeout)
				if err != nil {
					why = fmt.Sprintf("%s: %v", t, err)
					continue
				}
				if got := ssh.FingerprintSHA256(k); got != m.HostKey {
					why = fmt.Sprintf("%s presented %s, the topology pins %s", t, got, m.HostKey)
					continue
				}
				mu.Lock()
				keys[m.Node] = k
				mu.Unlock()
				return
			}
			mu.Lock()
			missing = append(missing, fmt.Sprintf("no pinned host key for %s in %s (%s)", m.Node, m.Group, why))
			mu.Unlock()
		}(m)
	}
	wg.Wait()
	sort.Strings(missing)
	return keys, missing
}

func groupsOf(members []objects.Member) map[string][]objects.Member {
	gs := map[string][]objects.Member{}
	for _, m := range members {
		gs[m.Group] = append(gs[m.Group], m)
	}
	return gs
}

// renderConfig writes the ssh_config and known_hosts text. Ids and targets passed the topology's validation, so they
// hold only [a-z0-9-], digits, dots, colons and brackets; the program path is quoted and its % doubled.
func renderConfig(topo *objects.Topology, keys map[string]ssh.PublicKey, exe, knownHosts string) (string, string) {
	gs := groupsOf(topo.Members)
	ids := make([]string, 0, len(gs))
	for id := range gs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var c, k strings.Builder
	fmt.Fprintf(&c, "# Generated by jumpcheck-verify config from topology serial %d. Do not edit: run config again.\n",
		topo.Serial)
	block := func(host, alias string, targets []string) {
		fmt.Fprintf(&c, "\nHost %s\n", host)
		fmt.Fprintf(&c, "    HostKeyAlias %s\n", alias)
		fmt.Fprintf(&c, "    UserKnownHostsFile %s\n", sshQuote(knownHosts))
		fmt.Fprintf(&c, "    StrictHostKeyChecking yes\n")
		fmt.Fprintf(&c, "    ProxyCommand %s connect -timeout 3s %s\n", sshQuote(exe), strings.Join(targets, " "))
	}
	for _, id := range ids {
		ms := gs[id]
		var all []string
		for _, m := range ms {
			all = append(all, m.Listen...)
		}
		block("jc-"+id, "jc-"+id, all)
		for _, m := range ms {
			block("jc-"+id+"-"+m.Node, "jc-"+id, m.Listen)
			if key := keys[m.Node]; key != nil {
				fmt.Fprintf(&k, "jc-%s %s", id, ssh.MarshalAuthorizedKey(key))
			}
		}
	}
	return c.String(), k.String()
}

// sshQuote quotes a path for ssh_config: double quotes, and % doubled so OpenSSH expands no token in it.
func sshQuote(p string) string {
	return `"` + strings.ReplaceAll(p, "%", "%%") + `"`
}

func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// dialFirst dials the targets in order, each with the timeout, and returns the first connection.
func dialFirst(ctx context.Context, targets []string, timeout time.Duration) (net.Conn, error) {
	var errs []string
	for _, t := range targets {
		d := net.Dialer{Timeout: timeout}
		c, err := d.DialContext(ctx, "tcp", t)
		if err == nil {
			return c, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", t, err))
	}
	return nil, fmt.Errorf("no member answered: %s", strings.Join(errs, "; "))
}

func runConnect(args []string, stdin io.Reader, stdout, errOut io.Writer) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(errOut)
	timeout := fs.Duration("timeout", 3*time.Second, "connect timeout per target")
	if fs.Parse(args) != nil || fs.NArg() == 0 || *timeout <= 0 || *timeout > time.Minute {
		fmt.Fprintln(errOut, configUsage)
		return 2
	}
	for _, t := range fs.Args() {
		if !objects.ParseTarget(t) {
			fmt.Fprintf(errOut, "jumpcheck-verify: %q is not a target (<address>:<port>)\n", t)
			return 2
		}
	}
	c, err := dialFirst(context.Background(), fs.Args(), *timeout)
	if err != nil {
		fmt.Fprintf(errOut, "jumpcheck-verify: %v\n", err)
		return 1
	}
	defer c.Close()
	// The node's side decides the end: stdin closing only half-closes the connection, so what the node still sends
	// reaches OpenSSH before the helper exits.
	go func() { _, _ = io.Copy(c, stdin); closeWrite(c) }()
	_, _ = io.Copy(stdout, c)
	return 0
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}
