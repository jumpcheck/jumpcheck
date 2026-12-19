// Command jumpcheck-bastion is the bastion log adapter (SPEC-formats 10.9, J13, cases V5 and V6). It runs as root on
// an existing OpenSSH bastion, or a Warpgate run as a host systemd unit with --log-format json (-source warpgate), follows the journal for the daemon's own executables, counts pre-authentication lines,
// seals every other line into its own log (id bst-..., key pinned in the topology's `bastions`), checkpoints it and
// uploads it to the controller like a node log (J9).
//
//	jumpcheck-bastion -config bastion.json -logkey key -log dir [-upload url [-upload-every 30s]]
//		[-every 5m] [-checkpoint-every 1m] [-unit ssh.service] [-sshd-config file] [-only-unit] [-exe /usr/sbin/sshd,...]
//		[-source openssh|warpgate]
//
// The records are the bastion's word: the adapter proves that the lines were not changed, dropped or reordered after
// it read them, not that they are true. Each verdict states the configuration the bastion ran with.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/bastion"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
	"github.com/jumpcheck/jumpcheck/node/upload"
)

// File is the adapter's configuration as a kit writes it: the pinned fleet and genesis, both chains, its id.
type File struct {
	Fleet      string   `json:"fleet"`
	Genesis    string   `json:"genesis"`
	Skew       int64    `json:"skew_s"`
	Bastion    string   `json:"bastion"`
	Manifests  [][]byte `json:"manifests"`
	Topologies [][]byte `json:"topologies"`
}

func main() {
	cfgF := flag.String("config", "", "the adapter file: fleet, genesis, skew_s, bastion, manifests, topologies")
	keyF := flag.String("logkey", "", "the adapter's log key (OpenSSH Ed25519 private key)")
	dir := flag.String("log", "", "the log directory; the resume state is kept beside it")
	up := flag.String("upload", "", "upload the log to this https URL (the controller's .../logs/<bastion>/leaves)")
	upEvery := flag.Duration("upload-every", 30*time.Second, "upload interval, 5s to 1h")
	every := flag.Duration("every", 5*time.Minute, "the heartbeat: a preauth record at least this often, 10s to 1h "+
		"(keep it under the manifest's checkpoint_interval_s)")
	cpEvery := flag.Duration("checkpoint-every", time.Minute, "how often the log's head is signed, 1s to 1h")
	onlyUnit := flag.Bool("only-unit", false, "keep only the connections of -unit (a host that runs a second sshd); "+
		"default: every process of -exe")
	sshdCfg := flag.String("sshd-config", "", "sshd's configuration file when it is not the default")
	unit := flag.String("unit", "ssh.service", "the daemon's systemd unit (ssh.service on Debian, sshd.service on RHEL)")
	exes := flag.String("exe", "/usr/sbin/sshd,/usr/lib/openssh/sshd-session,/usr/lib/openssh/sshd-auth",
		"the bastion's own executables, as the journal's _EXE names them")
	journald := flag.String("journald", "/usr/lib/systemd/systemd-journald", "journald's executable, for its "+
		"\"Suppressed\" lines")
	source := flag.String("source", "openssh", "the bastion: openssh, warpgate or teleport (their JSON logs; -unit "+
		"defaults to warpgate.service or teleport.service and -exe to /usr/local/bin/warpgate or teleport)")
	flag.Parse()
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
	switch *source {
	case "openssh":
	case "warpgate", "teleport":
		if !set["unit"] {
			*unit = *source + ".service"
		}
		if !set["exe"] {
			*exes = "/usr/local/bin/" + *source
		}
		if strings.Contains(*exes, ",") || *sshdCfg != "" || *onlyUnit {
			fmt.Fprintf(os.Stderr, "jumpcheck-bastion: -source %s takes one -exe (the binary the unit runs) "+
				"and no -sshd-config or -only-unit\n", *source)
			os.Exit(2)
		}
	default:
		fmt.Fprintln(os.Stderr, "jumpcheck-bastion: -source is openssh, warpgate or teleport")
		os.Exit(2)
	}
	if err := run(*cfgF, *keyF, *dir, *up, *upEvery, *every, *cpEvery, *unit, *exes, *journald, *sshdCfg, *source,
		*onlyUnit); err != nil {
		fmt.Fprintln(os.Stderr, "jumpcheck-bastion:", err)
		os.Exit(1)
	}
}

func run(cfgF, keyF, dir, upURL string, upEvery, every, cpEvery time.Duration, unit, exes, journald, sshdCfg, source string,
	onlyUnit bool) error {
	if cfgF == "" || keyF == "" || dir == "" {
		return errors.New("-config, -logkey and -log are required")
	}
	if every < 10*time.Second || every > time.Hour || cpEvery < time.Second || cpEvery > time.Hour {
		return errors.New("-every: 10s to 1h; -checkpoint-every: 1s to 1h")
	}
	if upURL != "" {
		if err := upload.CheckURL(upURL); err != nil || upEvery < 5*time.Second || upEvery > time.Hour {
			return errors.New("-upload needs an https URL (http only to loopback) and -upload-every of 5s to 1h")
		}
	}
	b, err := os.ReadFile(cfgF)
	if err != nil {
		return err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("adapter file: %w", err)
	}
	if !objects.BastionID(f.Bastion) || len(f.Manifests) == 0 || len(f.Topologies) == 0 {
		return errors.New("adapter file: fleet, genesis, a bastion id starting bst-, manifests and topologies are required")
	}
	st, err := objects.VerifyChains(f.Fleet, f.Genesis, f.Skew, f.Manifests, f.Topologies, time.Now().Unix())
	if err != nil {
		return err
	}
	man, _ := st.Stored()
	topo, _ := st.StoredTopology()
	kb, err := os.ReadFile(keyF)
	if err != nil {
		return err
	}
	k, err := ssh.ParseRawPrivateKey(kb)
	if err != nil {
		return fmt.Errorf("-logkey: %w", err)
	}
	lk, ok := k.(*ed25519.PrivateKey)
	if !ok {
		return errors.New("-logkey: not an Ed25519 key")
	}
	origin := man.Origin + "/" + f.Bastion
	pinned := topo.LogKey(f.Bastion)
	if pinned == nil || pinned.Name != origin || string(pinned.Raw) != string(lk.Public().(ed25519.PublicKey)) {
		return fmt.Errorf("the log key is not the log_vkey the topology's bastions entry %s names: a log signed "+
			"with another key verifies for nobody; ask the fleet operator to add the adapter to the topology", f.Bastion)
	}
	audit, err := objects.AuditPublicKey(man.V)
	if err != nil {
		return fmt.Errorf("audit_key: %w", err)
	}
	l, err := nodelog.Open(nodelog.Config{Dir: dir, Fleet: f.Fleet, Node: f.Bastion, Origin: origin, LogKey: *lk,
		Audit: audit})
	if err != nil {
		return err
	}
	defer l.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { // sign the head when the log grew
		signed := uint64(0)
		for range time.Tick(cpEvery) {
			if size := l.Size(); size != signed {
				if _, err := l.Checkpoint(); err != nil {
					log.Printf("bastion %s: checkpoint: %v", f.Bastion, err)
					continue
				}
				signed = size
			}
		}
	}()
	if upURL != "" {
		u := &upload.Uploader{URL: upURL, Log: l}
		go func() {
			if err := u.Run(ctx, upEvery, func(err error) { log.Printf("bastion %s: upload: %v", f.Bastion, err) }); err != nil {
				log.Printf("bastion %s: upload stopped: %v", f.Bastion, err)
			}
		}()
	}

	set := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, x := range strings.Split(s, ",") {
			if x = strings.TrimSpace(x); x != "" {
				m[x] = true
			}
		}
		return m
	}
	var host bastion.Host = bastion.SSHD{Unit: unit, File: sshdCfg}
	switch source {
	case "warpgate":
		host = bastion.Warpgate{Unit: unit, Binary: strings.TrimSpace(exes)}
	case "teleport":
		host = &bastion.Teleport{Unit: unit, Binary: strings.TrimSpace(exes)}
	}
	a := &bastion.Adapter{Log: l, Source: source, Host: host, Daemon: set(exes), Journald: set(journald),
		Unit: unit, State: filepath.Join(filepath.Dir(filepath.Clean(dir)), filepath.Base(dir)+".state.json"),
		Every: every, Logf: log.Printf}
	if onlyUnit {
		a.Units = map[string]bool{unit: true}
	}
	cursor, err := a.Cursor()
	if err != nil {
		return err
	}
	var all []string
	for x := range a.Daemon {
		all = append(all, x)
	}
	all = append(all, journald)
	src := &bastion.Journalctl{Exes: all, After: cursor}
	err = a.Run(ctx, src, false)
	if errors.Is(err, bastion.ErrCursorLost) { // the journal rotated past the cursor: record the gap, start at boot
		log.Printf("bastion %s: the journal no longer holds the resume cursor; recording a gap", f.Bastion)
		err = a.Run(ctx, &bastion.Journalctl{Exes: all}, true)
	}
	if errors.Is(err, context.Canceled) {
		if _, cerr := l.Checkpoint(); cerr != nil {
			log.Printf("bastion %s: final checkpoint: %v", f.Bastion, cerr)
		}
		return nil
	}
	return err
}
