package ceremony

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"golang.org/x/crypto/ssh"
)

// Show describes a manifest or topology payload from its own bytes alone: no plan, no fleet directory, no names
// from files the MSP keeps. A holder runs it on their own device, compares the digest with the one read aloud,
// and signs that same file there (red team CT-13). Keys appear as SHA256 fingerprints, to compare with
// ssh-keygen -lf on the holder's own key.
//
// keyFile, when given, is the holder's own public key: Show marks it and says which roles hold it, so the holder
// need not compare fingerprints by eye (UX run U4).
func Show(file, keyFile string) (string, error) {
	var mine *objects.Key
	if keyFile != "" {
		kb, err := readCapped(keyFile)
		if err != nil {
			return "", err
		}
		f := strings.Fields(string(kb))
		if len(f) < 2 {
			return "", fmt.Errorf("%s: not an OpenSSH public key line", keyFile)
		}
		if mine, err = objects.ParseKey(f[0] + " " + f[1]); err != nil {
			return "", fmt.Errorf("%s: %w", keyFile, err)
		}
	}
	payload, err := readCapped(file)
	if err != nil {
		return "", err
	}
	v, err := jcss.Parse(payload, jcss.Options{MaxBytes: objects.BundleCap})
	if err != nil {
		return "", fmt.Errorf("%s is not a manifest or topology payload (%w)", file, err)
	}
	typ := ""
	if t, ok := v.Get("typ"); ok {
		typ = t.Str
	}
	var b strings.Builder
	switch typ {
	case NSManifest:
		m, err := objects.ParseManifest(payload)
		if err != nil {
			return "", fmt.Errorf("%s: the node would refuse this manifest (%w)", file, err)
		}
		fmt.Fprintf(&b, "Manifest %d of fleet %s, valid %s to %s.\n", m.Serial, m.Fleet, day(numOf(v, "issued")),
			day(numOf(v, "not_after")))
		if m.Serial == 1 {
			b.WriteString("This is the genesis: its digest becomes the fleet's pin.\n")
		} else {
			fmt.Fprintf(&b, "It follows manifest %d (%s).\n", m.Serial-1, m.Prev)
		}
		// Roles in the order people meet them, root first; any role this tool does not know after them (UX run U4).
		var names []string
		for _, lim := range roleLimits {
			if _, ok := m.Roles[lim.name]; ok {
				names = append(names, lim.name)
			}
		}
		var other []string
		for n := range m.Roles {
			if !knownRole(n) {
				other = append(other, n)
			}
		}
		sort.Strings(other)
		names = append(names, other...)
		var found []string
		for _, n := range names {
			r := m.Roles[n]
			pin := "presence"
			if r.UV {
				pin = "PIN or biometric"
			}
			var fps []string
			for _, k := range r.Keys {
				fp := ssh.FingerprintSHA256(k.Pub)
				if mine != nil && string(k.Raw) == string(mine.Raw) {
					fp += "   <- your key"
					found = append(found, fmt.Sprintf("%s (%d of %d sign)", n, r.K, len(r.Keys)))
				}
				fps = append(fps, "    "+fp)
			}
			sort.Strings(fps)
			fmt.Fprintf(&b, "%s: %d of %d, %s:\n%s\n", n, r.K, len(r.Keys), pin, strings.Join(fps, "\n"))
		}
		fmt.Fprintf(&b, "Custody: %s. Log origin: %s.\n", m.Custody(), m.Origin)
		if mine != nil {
			if len(found) == 0 {
				fmt.Fprintf(&b, "YOUR KEY %s IS NOT IN THIS MANIFEST. Do not sign it; ask the coordinator why.\n",
					ssh.FingerprintSHA256(mine.Pub))
			} else {
				fmt.Fprintf(&b, "Your key %s is in: %s.\n", ssh.FingerprintSHA256(mine.Pub), strings.Join(found, ", "))
			}
		}
	case NSTopology:
		t, err := objects.TopologyOf(payload)
		if err != nil {
			return "", fmt.Errorf("%s: not a topology the node accepts (%w)", file, err)
		}
		fmt.Fprintf(&b, "Topology %d, valid %s to %s.\n", t.Serial, day(numOf(v, "issued")), day(numOf(v, "not_after")))
		for _, m := range t.Members {
			fmt.Fprintf(&b, "%s, group %s: listens on %s, dials from %s, host key %s, log key %s\n", m.Node, m.Group,
				strings.Join(m.Listen, ", "), strings.Join(m.Egress, ", "), m.HostKey, logFP(m.LogKey.Raw))
		}
	default:
		return "", fmt.Errorf("%s: typ %q is not a manifest or topology", file, safe(typ))
	}
	fmt.Fprintf(&b, "Digest: %s\nRead aloud: %s\n", objects.Digest(payload), aloud(objects.Digest(payload)))
	b.WriteString("Sign this file only if the digest is the one read aloud at the ceremony.\n")
	return b.String(), nil
}

func numOf(v *jcss.Value, name string) int64 {
	x, ok := v.Get(name)
	if !ok {
		return 0
	}
	return int64(x.Num)
}

func knownRole(n string) bool {
	for _, lim := range roleLimits {
		if lim.name == n {
			return true
		}
	}
	return false
}
