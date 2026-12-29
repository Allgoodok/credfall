package text

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Allgoodok/keyfall/internal/keyfile"
	"github.com/Allgoodok/keyfall/internal/scan"
)

// Input is what Keys prints.
type Input struct {
	Home     string
	Result   keyfile.Result
	Problems []scan.Problem
	Checked  []string
	Verbose  bool
	Now      time.Time
}

// Footer is printed at the end of every result.
const Footer = "No connections were made. No key values are shown or saved."

// certNeverExpires is the expiry OpenSSH writes for a certificate with no end.
const certNeverExpires = ^uint64(0)

// Keys prints the plain list of SSH keys.
func Keys(w io.Writer, in Input) {
	creds := in.Result.Credentials
	if len(creds) == 0 {
		// Never "you are safe": only what was looked at, and what wasn't found.
		fmt.Fprintln(w, "No private SSH keys found in the standard places.")
	} else {
		fmt.Fprintln(w, "If someone got into this laptop, they would hold:")
		fmt.Fprintf(w, "\n  %s\n", plural(len(creds), "private SSH key"))
		for _, c := range creds {
			printCredential(w, in, c)
		}
	}

	if len(in.Result.Hardware) > 0 {
		fmt.Fprintln(w, "\nHARDWARE KEYS")
		for _, loc := range in.Result.Hardware {
			fmt.Fprintf(w, "  %s: useless without the physical key. Not counted.\n", Path(in.Home, loc.Path))
		}
	}

	if len(in.Result.Unreadable) > 0 || len(in.Problems) > 0 {
		fmt.Fprintln(w, "\nCOULDN'T CHECK")
		for _, u := range in.Result.Unreadable {
			fmt.Fprintf(w, "  %s line %d: %s\n", Path(in.Home, u.Path), u.Line, u.Problem)
		}
		for _, p := range in.Problems {
			if p.Line > 0 {
				fmt.Fprintf(w, "  %s line %d: %s\n", Path(in.Home, p.Path), p.Line, p.Reason)
			} else {
				fmt.Fprintf(w, "  %s: %s\n", Path(in.Home, p.Path), p.Reason)
			}
		}
	}

	fmt.Fprintln(w)
	if in.Verbose {
		fmt.Fprintf(w, "Ignored %s (harmless on their own).\n", plural(in.Result.PublicKeys, "public key"))
		if in.Result.KnownHosts > 0 {
			fmt.Fprintf(w, "known_hosts lists %s. It shows where this laptop connected, not which key opens what.\n",
				plural(in.Result.KnownHosts, "server key"))
		}
	}
	var checked []string
	for _, c := range in.Checked {
		checked = append(checked, Path(in.Home, c))
	}
	if len(checked) > 0 {
		fmt.Fprintf(w, "Checked: %s\n", strings.Join(checked, ", "))
	}
	fmt.Fprintln(w, "This version checks SSH keys only.")
	fmt.Fprintln(w, Footer)
}

func printCredential(w io.Writer, in Input, c keyfile.Credential) {
	fmt.Fprintf(w, "\n  %s\n", Path(in.Home, c.Locations[0].Path))

	keyType := "key of unknown type"
	if c.KeyType != "" {
		keyType = Clean(c.KeyType)
	}
	lock := "no passphrase"
	if c.Locked {
		lock = "locked with a passphrase"
	}
	fp := "fingerprint unknown"
	switch c.Pairing {
	case keyfile.PairExact:
		fp = Clean(c.Fingerprint)
	case keyfile.PairGuessed:
		fp = Clean(c.Fingerprint) + " (guessed)"
	}
	fmt.Fprintf(w, "     %s, %s, %s\n", keyType, lock, fp)

	for _, loc := range c.Locations[1:] {
		fmt.Fprintf(w, "     same key also at %s\n", Path(in.Home, loc.Path))
	}
	if c.Cert != nil {
		fmt.Fprintf(w, "     %s\n", certLine(c.Cert, in.Now))
	}
	for _, n := range c.Notes {
		fmt.Fprintf(w, "     note: %s\n", noteText(in.Home, n))
	}
}

func certLine(c *keyfile.CertInfo, now time.Time) string {
	users := "any user name"
	if len(c.Principals) > 0 {
		names := make([]string, 0, len(c.Principals))
		for i, p := range c.Principals {
			if i == 10 {
				names = append(names, fmt.Sprintf("and %d more", len(c.Principals)-10))
				break
			}
			names = append(names, Clean(p))
		}
		users = "users " + strings.Join(names, ", ")
	}
	switch {
	case c.ValidBefore == certNeverExpires:
		return fmt.Sprintf("has a certificate for %s, with no expiry", users)
	case c.ValidBefore > 1<<40:
		return fmt.Sprintf("has a certificate for %s, valid far into the future", users)
	}
	expiry := time.Unix(int64(c.ValidBefore), 0).UTC()
	if !expiry.After(now) {
		return fmt.Sprintf("has a certificate for %s, expired %s", users, expiry.Format("2 January 2006"))
	}
	return fmt.Sprintf("has a certificate for %s, valid until %s", users, expiry.Format("2 January 2006"))
}

// noteText returns the one fixed sentence for a note.
func noteText(home string, n keyfile.Note) string {
	switch n.Kind {
	case keyfile.NoteLoosePermissions:
		return Path(home, n.Path) + " can be read by other users of this machine"
	case keyfile.NotePubMismatch:
		return Path(home, n.Path) + " sits next to this key but belongs to a different one. Misleading, not dangerous"
	case keyfile.NoteGuessedPair:
		return "fingerprint taken from " + Path(home, n.Path) + ". A guess, because file names can lie"
	case keyfile.NoteOpensThisMachine:
		return "this key also opens this machine: it is listed in authorized_keys"
	case keyfile.NoteUnlockedCopy:
		return "the copy at " + Path(home, n.Path) + " has no passphrase, so the passphrase on the other copy protects nothing"
	}
	return ""
}

func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
