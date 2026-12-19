// Package bastion is the bastion log adapter (SPEC-formats 10.9, J13, case V5): it runs on an existing bastion's
// host, follows the journal, keeps the lines of the bastion's own processes, counts the pre-authentication ones and
// seals the rest into its own log, which is checkpointed, witnessed and uploaded like a node log.
package bastion

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// Entry is one journal entry, from its trusted fields only (R8): the writer's executable, pid and uid as the journal
// recorded them, never SYSLOG_IDENTIFIER.
type Entry struct {
	Msg    []byte
	PID    int64
	UID    int64
	Exe    string
	Comm   string
	Unit   string // _SYSTEMD_UNIT: after login pam_systemd moves sshd's processes into the user's session scope
	Boot   []byte // 16 bytes: _BOOT_ID
	SeqID  []byte // 16 bytes: the cursor's s=
	Seq    int64  // the cursor's i=
	T      int64  // __REALTIME_TIMESTAMP, in seconds
	Cursor string
	// LineBreak is the trusted _LINE_BREAK: journald split a longer line ("line-max") or cut it otherwise; the
	// entry holds only a part of what the bastion wrote.
	LineBreak string
}

// ParseEntry reads one line of `journalctl -o json`. MESSAGE is a string, or an array of byte values when the
// journal holds bytes that are not UTF-8.
func ParseEntry(line []byte) (Entry, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil {
		return Entry{}, fmt.Errorf("journal entry: %w", err)
	}
	str := func(k string) string {
		var s string
		_ = json.Unmarshal(raw[k], &s)
		return s
	}
	var e Entry
	var ms string
	if json.Unmarshal(raw["MESSAGE"], &ms) == nil {
		e.Msg = []byte(ms)
	} else {
		var bs []int
		if err := json.Unmarshal(raw["MESSAGE"], &bs); err != nil {
			return Entry{}, errors.New("journal entry: no MESSAGE")
		}
		for _, b := range bs {
			e.Msg = append(e.Msg, byte(b))
		}
	}
	var err error
	if e.PID, err = strconv.ParseInt(str("_PID"), 10, 64); err != nil {
		return Entry{}, errors.New("journal entry: no trusted _PID")
	}
	if e.UID, err = strconv.ParseInt(str("_UID"), 10, 64); err != nil {
		return Entry{}, errors.New("journal entry: no trusted _UID")
	}
	e.Exe, e.Comm, e.Unit, e.LineBreak = str("_EXE"), str("_COMM"), str("_SYSTEMD_UNIT"), str("_LINE_BREAK")
	if e.Boot, err = hex.DecodeString(str("_BOOT_ID")); err != nil || len(e.Boot) != 16 {
		return Entry{}, errors.New("journal entry: no _BOOT_ID")
	}
	us, err := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil {
		return Entry{}, errors.New("journal entry: no __REALTIME_TIMESTAMP")
	}
	e.T = us / 1e6
	e.Cursor = str("__CURSOR")
	for _, f := range strings.Split(e.Cursor, ";") {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "s":
			e.SeqID, err = hex.DecodeString(v)
		case "i":
			e.Seq, err = strconv.ParseInt(v, 16, 64)
		}
		if err != nil {
			return Entry{}, errors.New("journal entry: cursor not readable")
		}
	}
	if len(e.SeqID) != 16 || e.Seq <= 0 {
		return Entry{}, errors.New("journal entry: cursor without s= and i=")
	}
	return e, nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Source gives journal entries in journal order.
type Source interface {
	Next(ctx context.Context) (Entry, error)
}

// Journalctl follows the journal with journalctl for the given executables (the bastion's daemon and session
// binaries, and journald itself for its "Suppressed" lines), from after a cursor or from the start of the current
// boot. ErrCursorLost: the journal no longer holds the cursor (rotated away), which the adapter records as a gap.
type Journalctl struct {
	Path  string   // journalctl; "" means "journalctl"
	Exes  []string // matched as _EXE=..., which journalctl ORs
	After string   // a cursor; "" starts at the current boot
	cmd   *exec.Cmd
	r     *bufio.Reader
	out   io.ReadCloser
	read  bool // an entry was read: a later exit is not a lost cursor
}

var ErrCursorLost = errors.New("journal: the cursor is no longer in the journal")

func (j *Journalctl) start(ctx context.Context) error {
	path := j.Path
	if path == "" {
		path = "journalctl"
	}
	args := []string{"-o", "json", "--follow", "--no-tail", "--all"}
	if j.After != "" {
		args = append(args, "--after-cursor="+j.After)
	} else {
		args = append(args, "--boot")
	}
	for _, x := range j.Exes {
		args = append(args, "_EXE="+x)
	}
	j.cmd = exec.CommandContext(ctx, path, args...)
	var err error
	if j.out, err = j.cmd.StdoutPipe(); err != nil {
		return err
	}
	stderr := &strings.Builder{}
	j.cmd.Stderr = stderr
	if err := j.cmd.Start(); err != nil {
		return fmt.Errorf("journal: starting journalctl: %w", err)
	}
	j.r = bufio.NewReaderSize(j.out, 1<<16)
	return nil
}

// Next returns the next entry, starting journalctl at the first call.
func (j *Journalctl) Next(ctx context.Context) (Entry, error) {
	if j.cmd == nil {
		if err := j.start(ctx); err != nil {
			return Entry{}, err
		}
	}
	line, err := j.r.ReadBytes('\n')
	if err != nil {
		werr := j.cmd.Wait()
		if j.After != "" && werr != nil && !j.read {
			return Entry{}, ErrCursorLost
		}
		return Entry{}, fmt.Errorf("journal: journalctl stopped: %v %v", err, werr)
	}
	j.read = true
	e, err := ParseEntry(line)
	if err != nil {
		return Entry{}, entryErr{err} // one unreadable entry is skipped, not fatal
	}
	return e, nil
}
