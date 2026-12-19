package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// runCalendar is the calendar subcommand: the fleet's expiries, earliest first, with an exit status for monitoring.
func runCalendar(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("calendar", flag.ContinueOnError)
	fs.SetOutput(errOut)
	genesis := fs.String("genesis", "", "the fleet's genesis digest, pinned out of band (sha256:<hex>)")
	nowF := fs.Int64("now", 0, "judge at this unix time instead of the clock")
	warnF := fs.String("warn", "60,30,7", "warn thresholds in days, comma-separated")
	jsonF := fs.Bool("json", false, "print the entries as JSON (one array)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *genesis == "" {
		fmt.Fprintln(errOut, usage)
		return 2
	}
	var warn []int
	for _, w := range strings.Split(*warnF, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(w))
		if err != nil || n < 1 || n > 3650 {
			fmt.Fprintf(errOut, "jumpcheck-verify: -warn %q: give days from 1 to 3650, comma-separated\n", *warnF)
			return 2
		}
		warn = append(warn, n)
	}
	sort.Ints(warn)
	now := *nowF
	if now == 0 {
		now = time.Now().Unix()
	}
	dir := fs.Arg(0)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		fmt.Fprintf(errOut, "jumpcheck-verify: %s is not a fleet directory\n", dir)
		return 2
	}
	ds, err := objects.Calendar(os.DirFS(dir), *genesis, now, warn)
	if err != nil {
		fmt.Fprintf(errOut, "jumpcheck-verify: the fleet directory does not verify, so its dates cannot be trusted: %v\n"+
			"Check that -genesis is the digest pinned for this fleet and that the files are the ones the fleet's "+
			"signers produced.\n", err)
		return 1
	}
	code, nearest := 0, warn[len(warn)-1]
	for _, d := range ds {
		switch {
		case d.Level == "expired":
			code = 4
		case d.Level != "":
			if code == 0 {
				code = 3
			}
			if n, _ := strconv.Atoi(strings.TrimSuffix(d.Level, "d")); n < nearest {
				nearest = n
			}
		}
	}
	if *jsonF {
		if ds == nil {
			ds = []objects.Due{}
		}
		b, _ := json.MarshalIndent(ds, "", "  ")
		fmt.Fprintln(out, string(b))
		return code
	}
	ws := make([]string, len(warn))
	for i, w := range warn {
		ws[i] = strconv.Itoa(w)
	}
	fmt.Fprintf(out, "Fleet calendar at %s (warnings at %s days)\n\n", ts(now), strings.Join(ws, ", "))
	for _, d := range ds {
		mark := d.Level
		switch {
		case mark == "expired":
			mark = "EXPIRED"
		case mark != "":
			mark = "within " + mark
		default:
			mark = "ok"
		}
		fmt.Fprintf(out, "%s  %-13s  %s  %s\n", ts(d.At), mark, left(d.At-now), d.Name)
		fmt.Fprintf(out, "    then: %s\n    renewed by: %s\n", d.Effect, d.Who)
		if len(d.Nodes) > 1 {
			fmt.Fprintf(out, "    in the bundles of: %s\n", strings.Join(d.Nodes, ", "))
		}
	}
	switch code {
	case 4:
		fmt.Fprintln(out, "\nSomething has expired: renew it first, starting with the earliest entry.")
	case 3:
		fmt.Fprintf(out, "\nSomething expires within %d days: plan its renewal now.\n", nearest)
	default:
		fmt.Fprintf(out, "\nNothing expires within %d days.\n", warn[len(warn)-1])
	}
	return code
}

// left is the time to a date in days, or "past" (stays narrow for the column).
func left(s int64) string {
	if s <= 0 {
		return fmt.Sprintf("%5s", "past")
	}
	return fmt.Sprintf("%4dd", (s+86399)/86400)
}
