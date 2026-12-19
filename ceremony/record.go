package ceremony

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// Record is what the custodian files after a ceremony (ceremony design, principle 5): who was present, what was agreed, and
// which keys sat in which slot.
type Record struct {
	Kind     string       `json:"kind"`
	Date     string       `json:"date"`
	Fleet    string       `json:"fleet"`
	Label    string       `json:"label"`
	Genesis  string       `json:"genesis"`
	Present  []string     `json:"present"`
	Plan     string       `json:"plan_digest"`
	Heads    []RecordHead `json:"heads"`
	Slots    []RecordSlot `json:"slots"`
	Note     string       `json:"note,omitempty"`
	Complete bool         `json:"complete"`
	// Rehearsal is set when the clock came from -now, not the computer (red team CT-19).
	Rehearsal bool `json:"rehearsal,omitempty"`
}

// RecordHead is a chain head as recorded.
type RecordHead struct {
	Chain   string   `json:"chain"`
	Serial  int      `json:"serial"`
	Digest  string   `json:"digest"`
	Signers []string `json:"signers"`
	Done    bool     `json:"done"`
	Waiting string   `json:"waiting,omitempty"`
}

// RecordSlot is one key slot as recorded: the holder and the key's fingerprint.
type RecordSlot struct {
	Slot   string `json:"slot"`
	Holder string `json:"holder"`
	Device string `json:"device"`
	Key    string `json:"key"`
}

// WriteRecord writes records/<date>-<kind>.json and .md and returns the markdown.
// An existing record is never replaced: a second record of the same kind on one day gets -2, -3 (red team CT-17).
// rehearsal marks a record made with a clock set by hand.
func WriteRecord(dir string, p *Plan, kind string, present []string, note string, now int64, rehearsal bool) (string,
	error) {
	if kind != "genesis" && kind != "manifest" && kind != "topology" {
		return "", fmt.Errorf("kind %q: genesis, manifest or topology", kind)
	}
	if len(present) == 0 {
		return "", fmt.Errorf("name who was present (-present \"Name, Name\")")
	}
	for _, x := range append(append([]string(nil), present...), note) {
		if prob := badText(x, true); prob != "" {
			return "", fmt.Errorf("%q %s: the record would not read as written", x, prob)
		}
	}
	st, err := Collect(dir, p)
	if err != nil {
		return "", err
	}
	pb, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		return "", err
	}
	genesis, _ := Genesis(dir)
	r := Record{Kind: kind, Date: time.Unix(now, 0).UTC().Format("2006-01-02 15:04"), Fleet: st.State.Fleet,
		Label: p.Label, Genesis: genesis, Present: present, Plan: objects.Digest(pb), Note: note, Complete: true,
		Rehearsal: rehearsal}
	for _, h := range st.Heads {
		r.Heads = append(r.Heads, RecordHead{h.Chain, h.Serial, h.Digest, h.Signers, h.Done, h.Waiting})
		if !h.Done {
			r.Complete = false
		}
	}
	for _, s := range Slots(p) {
		key := "not collected"
		if s.Device == "x25519" {
			if a, err := readAudit(dir, s); err == nil {
				key = "x25519 " + a
			}
		} else if k, err := ReadKey(dir, s); err == nil {
			key = objects.Fingerprint(k.Pub.Marshal())
		}
		r.Slots = append(r.Slots, RecordSlot{s.Path(), s.Who, s.Device, key})
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	stem := filepath.Join(dir, "records", time.Unix(now, 0).UTC().Format("2006-01-02")+"-"+kind)
	base := stem
	for i := 2; ; i++ {
		_, e1 := os.Stat(base + ".json")
		_, e2 := os.Stat(base + ".md")
		if os.IsNotExist(e1) && os.IsNotExist(e2) {
			break
		}
		base = fmt.Sprintf("%s-%d", stem, i)
	}
	md := recordMarkdown(r)
	if err := writeAtomic(base+".json", append(b, '\n')); err != nil {
		return "", err
	}
	return md, writeAtomic(base+".md", []byte(md))
}

func recordMarkdown(r Record) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Ceremony record: %s, %s\n\n", r.Label, r.Kind)
	fmt.Fprintf(&b, "- Date (UTC): %s\n- Fleet id: %s\n- Genesis digest (the pin): %s\n- Present: %s\n- Plan: %s\n",
		r.Date, r.Fleet, r.Genesis, strings.Join(r.Present, ", "), r.Plan)
	if !r.Complete {
		b.WriteString("- NOT COMPLETE: an object below still waits for signatures.\n")
	}
	if r.Rehearsal {
		b.WriteString("- REHEARSAL: the clock was set by hand (-now); this record is not of a real ceremony.\n")
	}
	if r.Note != "" {
		fmt.Fprintf(&b, "- Note: %s\n", r.Note)
	}
	b.WriteString("\n## Agreed objects\n\n| Object | Serial | Digest | Signed by | Verified |\n|---|---|---|---|---|\n")
	for _, h := range r.Heads {
		ok := "yes"
		if !h.Done {
			ok = "no: " + h.Waiting
		}
		fmt.Fprintf(&b, "| %s | %d | %s | %s | %s |\n", ChainKind(h.Chain), h.Serial, h.Digest,
			strings.Join(h.Signers, ", "), ok)
	}
	b.WriteString("\n## Keys by slot\n\n| Slot | Holder | Device | Key |\n|---|---|---|---|\n")
	for _, s := range r.Slots {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", s.Slot, s.Holder, s.Device, s.Key)
	}
	b.WriteString("\nThe custodian files this record. The auditor will ask for it.\n")
	return b.String()
}
