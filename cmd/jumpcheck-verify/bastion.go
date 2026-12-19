package main

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// bastionNote is said once for any bundle with a bastion log (SPEC-formats 10.9, "what this buys").
const bastionNote = "a bastion log is the bastion's word: OpenSSH logs no session id and no user signature, so a " +
	"login there is not proven as a node's auth_ok is; its lines are sealed and witnessed from the moment the adapter " +
	"read them, and lines from before the adapter started, in a gap or dropped by the journal are not covered"

// warpgateNote is said once for any bundle with a Warpgate bastion log (10.9, Warpgate).
const warpgateNote = "a Warpgate log is Warpgate's word: it names its own session ids but carries no user " +
	"signature, so a login there is not proven as a node's auth_ok is; Warpgate's database (users, roles, targets, " +
	"parameters) as it stood when the adapter started is not covered, and of its later changes only those made " +
	"through this node's admin API (admin_change); direct database edits, command-line changes and other cluster " +
	"nodes write nothing here; what happens inside a shell, exec or subsystem on a target is not logged"

// teleportNote is said once for any bundle with a Teleport bastion log (10.9, Teleport, red team T8, T9, T12, T13).
const teleportNote = "a Teleport log is Teleport's word: it names its own session ids but carries no user " +
	"signature, so a session there is not proven as a node's auth_ok is; a successful SSH authentication writes no " +
	"event, so a connection that opens no session or forward leaves nothing; a forward refused by " +
	"allow_tcp_forwarding writes nothing; forwards and scp transfers are not tied to a session; window resizes, " +
	"printed output and session recordings are not sealed; audit events are written asynchronously, so their " +
	"time is the event's time field, not the line's order; a change made with tctl on the auth host names the " +
	"host's identity, not a person; Teleport's backend (users, roles, certificate authorities) as it stood when " +
	"the adapter started is not covered"

// renderBastions says, per bastion log, what its records show and what they cannot (10.9).
func renderBastions(w io.Writer, r *objects.AuditReport) {
	if len(r.Bastions) == 0 {
		return
	}
	fmt.Fprintln(w, "\nbastion logs (the bastion's own lines, sealed as the adapter read them)")
	openssh, warpgate, teleport := false, false, false
	for _, b := range r.Bastions {
		switch b.Source {
		case "warpgate":
			warpgate = true
		case "teleport":
			teleport = true
		default:
			openssh = true
		}
		fmt.Fprintf(w, "  %s  %s %s\n", b.Log, dash(b.Source), dash(b.Version))
		if b.First != 0 && b.Until != 0 {
			fmt.Fprintf(w, "    window %s to %s (first record to the last cosigned checkpoint)\n", ts(b.First), ts(b.Until))
		}
		if b.Lines == 0 {
			fmt.Fprintln(w, "    no line opened")
		} else {
			kinds := make([]string, 0, len(b.Events))
			for k := range b.Events {
				kinds = append(kinds, k)
			}
			sort.Strings(kinds)
			for i, k := range kinds {
				kinds[i] = fmt.Sprintf("%s %d", k, b.Events[k])
			}
			fmt.Fprintf(w, "    %s opened: %s (level %s)\n", plural(b.Lines, "line", "lines"), strings.Join(kinds, ", "),
				strings.Join(b.Levels, ", "))
		}
		if b.Sealed > 0 {
			fmt.Fprintf(w, "    %s sealed, not opened by this bundle\n", plural(b.Sealed, "record", "records"))
		}
		switch {
		case b.Configs == 0:
			fmt.Fprintln(w, "    configuration not opened: what the bastion allows is not known")
		case len(b.Allows) > 0:
			fmt.Fprintf(w, "    shells or other channels possible: targets incomplete (allows %s)\n",
				strings.Join(b.Allows, ", "))
		}
		for _, l := range b.Levels {
			if l == "verbose" {
				fmt.Fprintln(w, "    at level verbose, allowed forwards and their targets are not logged")
			}
		}
		if b.RateBurst != 0 {
			fmt.Fprintf(w, "    the journal may drop lines; dropped counts are in the log: %d dropped\n", b.Suppressed)
		}
		if b.Source == "warpgate" {
			renderWarpgate(w, b)
		}
		if b.Source == "teleport" {
			renderTeleport(w, b)
		}
		var not []string
		if b.LowLevel > 0 && b.Source == "teleport" {
			not = append(not, fmt.Sprintf("%d lines while Teleport's level was not INFO", b.LowLevel))
		} else if b.LowLevel > 0 && b.Source == "warpgate" {
			not = append(not, fmt.Sprintf("%d lines under a log filter other than Warpgate's default", b.LowLevel))
		} else if b.LowLevel > 0 {
			not = append(not, fmt.Sprintf("%d lines of connections below VERBOSE", b.LowLevel))
		}
		if b.Gaps > 0 {
			not = append(not, plural(b.Gaps, "gap", "gaps"))
		}
		if b.Preauth > 0 {
			not = append(not, fmt.Sprintf("%d pre-authentication lines (counted only)", b.Preauth))
		}
		if len(not) > 0 {
			fmt.Fprintf(w, "    not sealed: %s\n", strings.Join(not, ", "))
		}
		if b.Unlinked > 0 {
			fmt.Fprintf(w, "    %s from a session child no opened login names (the adapter may have started "+
				"mid-session, or that record is sealed): not tied to a user\n", plural(b.Unlinked, "line", "lines"))
		}
		if b.Configs > 0 && !b.Measured() {
			if b.Source == "teleport" {
				fmt.Fprintf(w, "    version not among the measured Teleport %s: its log may read differently\n",
					strings.Join(objects.MeasuredTeleport, ", "))
			} else if b.Source == "warpgate" {
				fmt.Fprintf(w, "    version not among the measured Warpgate %s: its log may read differently\n",
					strings.Join(objects.MeasuredWarpgate, ", "))
			} else {
				fmt.Fprintf(w, "    version not among the measured OpenSSH %s: the line patterns may read it differently\n",
					strings.Join(objects.MeasuredOpenSSH, ", "))
			}
		}
	}
	if openssh {
		fmt.Fprintln(w, "  "+bastionNote)
	}
	if warpgate {
		fmt.Fprintln(w, "  "+warpgateNote)
	}
	if teleport {
		fmt.Fprintln(w, "  "+teleportNote)
	}
}

// renderWarpgate says what a Warpgate log's opened lines show per session, and what they cannot (10.9, Warpgate).
func renderWarpgate(w io.Writer, b *objects.BastionLog) {
	if n := b.Events["login"]; n > 0 {
		ssh, none := b.WarpgateLogins()
		fmt.Fprintf(w, "    %s of any protocol; %d with an SSH line; %d credentials accepted, no target session\n",
			plural(n, "login", "logins"), ssh, none)
	}
	if b.Events["forward_request"] > 0 {
		fmt.Fprintln(w, "    forward_request lines are requests: Warpgate logs a refusal without the session or the "+
			"forward's channel, so whether a forward went through is not shown")
	}
	if b.Split > 0 {
		fmt.Fprintf(w, "    %d lines the journal split, sealed in parts as unparsed\n", b.Split)
	}
	if b.UnmeasuredTypes > 0 {
		fmt.Fprintf(w, "    %s of an audit type the reader does not know, sealed as unparsed\n",
			plural(b.UnmeasuredTypes, "line", "lines"))
	}
}

// renderTeleport says what a Teleport log covers in its layout and what its counts show (10.9, Teleport).
func renderTeleport(w io.Writer, b *objects.BastionLog) {
	if b.Configs > 0 {
		has := false
		for _, x := range b.Services {
			has = has || x == "ssh"
		}
		fmt.Fprintf(w, "    services %s\n", strings.Join(b.Services, ", "))
		if !has {
			fmt.Fprintln(w, "    no SSH service on this host: sessions are logged on each node, not here")
		}
		if b.Local+b.Relayed > 0 {
			fmt.Fprintf(w, "    %d session events of this host's SSH service; %d of other cluster members (written "+
				"here by auth or a recording proxy), which are those members' word (any joined agent can submit them)\n", b.Local, b.Relayed)
		}
		switch b.RecordingMode {
		case "proxy", "proxy-sync":
			fmt.Fprintf(w, "    recording mode %s: sessions are missing from this log (measured: two sessions left one "+
				"session start and no command or end; a proxy-only host logged none); the cluster's audit log holds "+
				"them\n", b.RecordingMode)
		case "unknown":
			fmt.Fprintln(w, "    recording mode not in this host's configuration (the cluster's resource holds it); "+
				"under recording at the proxy, sessions are missing from this log")
		}
		if b.ProxyProtocol != "off" {
			fmt.Fprintf(w, "    source addresses are the client's claim (proxy_protocol %s)\n", b.ProxyProtocol)
		}
	}
	if b.LevelGaps > 0 {
		fmt.Fprintf(w, "    %s in which the level was not INFO or not confirmed: lines in them may be missing\n",
			plural(b.LevelGaps, "window", "windows"))
	}
	if b.LevelChangeSeen > 0 {
		fmt.Fprintf(w, "    %s Teleport wrote on a level change (a sign, not proof of a complete window)\n",
			plural(b.LevelChangeSeen, "line", "lines"))
	}
	if n := b.Events["audit_lost"]; n > 0 {
		fmt.Fprintf(w, "    %s audit events were lost before Teleport wrote them\n", plural(n, "line says", "lines say"))
	}
	if b.OtherProcess > 0 {
		fmt.Fprintf(w, "    %s of a process other than Teleport's main one (an older process after a reload, or a "+
			"re-executed child): their level is not known\n", plural(b.OtherProcess, "line", "lines"))
	}
	if b.Duplicates > 0 {
		fmt.Fprintf(w, "    %d second copies of audit events dropped (equal apart from cluster_name)\n", b.Duplicates)
	}
	if b.Conflicts > 0 {
		fmt.Fprintf(w, "    %d audit events reuse an earlier event's id with other content, sealed\n", b.Conflicts)
	}
	if b.AuditCut > 0 || b.Split > 0 {
		fmt.Fprintf(w, "    %d audit lines and %d other lines cut at 8192 bytes, sealed as unparsed\n", b.AuditCut, b.Split)
	}
	if b.UnmeasuredTypes > 0 {
		fmt.Fprintf(w, "    %s of an audit event the reader does not know, sealed as unparsed\n",
			plural(b.UnmeasuredTypes, "line", "lines"))
	}
}
