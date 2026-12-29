package text

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Allgoodok/credfall/internal/keyfile"
	"github.com/Allgoodok/credfall/internal/scan/aws"
	"github.com/Allgoodok/credfall/internal/scan/finders"
	"github.com/Allgoodok/credfall/internal/scan/github"
	sshscan "github.com/Allgoodok/credfall/internal/scan/ssh"
	"github.com/Allgoodok/credfall/internal/secret"
)

// Footer is printed at the end of every result.
const Footer = "No connections were made. No key values are shown or saved."

// unknownReach is the fixed line for a credential whose reach can't be seen.
const unknownReach = "what else it opens: unknown offline"

// certNeverExpires is the expiry OpenSSH writes for a certificate with no end.
const certNeverExpires = ^uint64(0)

const dateForm = "2 January 2006"

// Options change how a result is printed, and never what it says.
type Options struct {
	// Verbose adds the ignored items and the reasons.
	Verbose bool
	// Color adds terminal colour. Every coloured line says the same in
	// words, so nothing is lost without it.
	Color bool
}

// The colours, as the numbers of terminal codes. Bold marks headings, cyan
// the credentials, yellow what is guessed or unknown, and faint what doesn't
// count.
const (
	plain  = ""
	bold   = "1"
	cyan   = "1;36"
	yellow = "33"
	faint  = "2"
)

type printer struct {
	w     io.Writer
	home  string
	now   time.Time
	color bool
}

// styled prints one line. With colour on, the text of the line is wrapped in
// the colour; the blank line and the indent before it are left alone. Every
// name in the text has been through Clean, so the only terminal codes in the
// output are the ones written here.
func (p *printer) styled(style, format string, args ...any) {
	s := fmt.Sprintf(format, args...)
	text := strings.TrimLeft(s, "\n ")
	if !p.color || style == plain || text == "" {
		fmt.Fprintln(p.w, s)
		return
	}
	fmt.Fprintf(p.w, "%s\x1b[%sm%s\x1b[0m\n", s[:len(s)-len(text)], style, text)
}

func (p *printer) line(format string, args ...any) { p.styled(plain, format, args...) }

// head prints the first line or the name of a section.
func (p *printer) head(format string, args ...any) { p.styled(bold, format, args...) }

// title prints the line that names a credential.
func (p *printer) title(format string, args ...any) { p.styled(cyan, "\n  "+format, args...) }

// detail prints one indented line under a credential.
func (p *printer) detail(format string, args ...any) { p.line("     "+format, args...) }

// unsure prints a detail that states a guess or something unknown.
func (p *printer) unsure(format string, args ...any) { p.styled(yellow, "     "+format, args...) }

func (p *printer) path(path string) string { return Path(p.home, path) }

func (p *printer) at(path string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s line %d", p.path(path), line)
	}
	return p.path(path)
}

func quote(name string) string { return `"` + Clean(name) + `"` }

// account shortens an account number, as in "1234…9012".
func account(a string) string {
	if len(a) != 12 {
		return Clean(a)
	}
	return a[:4] + "…" + a[8:]
}

func role(name, acct string) string {
	return fmt.Sprintf("role %s in account %s", Clean(name), account(acct))
}

// List prints the plain list of everything the finders found.
func List(w io.Writer, res finders.Results, opts Options) {
	p := &printer{w: w, home: res.Home, now: res.Now, color: opts.Color}
	verbose := opts.Verbose

	var awsUsable, awsDead []aws.Credential
	for _, c := range res.AWS.Credentials {
		if c.Usable {
			awsUsable = append(awsUsable, c)
		} else {
			awsDead = append(awsDead, c)
		}
	}
	var ssoUsable, ssoDead []aws.SSOSession
	for _, s := range res.AWS.SSO {
		if s.Usable {
			ssoUsable = append(ssoUsable, s)
		} else {
			ssoDead = append(ssoDead, s)
		}
	}
	keys := res.SSH.Keys.Credentials
	total := len(awsUsable) + len(ssoUsable) + len(res.GitHub.Tokens) + len(keys)

	if total == 0 {
		// Never "you are safe": only what was looked at, and what wasn't found.
		p.head("No usable AWS, GitHub or SSH keys found in the standard places.")
	} else {
		var parts []string
		for _, part := range []struct {
			n    int
			name string
		}{{len(awsUsable) + len(ssoUsable), "AWS"}, {len(res.GitHub.Tokens), "GitHub"}, {len(keys), "SSH"}} {
			if part.n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", part.n, part.name))
			}
		}
		p.head("Found %s on this laptop: %s.", plural(total, "credential"), strings.Join(parts, ", "))
	}

	if len(awsUsable)+len(ssoUsable) > 0 {
		p.head("\nAWS")
		for _, c := range awsUsable {
			p.awsCredential(c)
		}
		for _, s := range ssoUsable {
			p.ssoSession(s)
		}
	}
	if len(res.GitHub.Tokens) > 0 {
		p.head("\nGITHUB")
		for _, t := range res.GitHub.Tokens {
			p.token(t)
		}
	}
	if len(keys) > 0 {
		p.head("\nSSH")
		for _, c := range keys {
			p.sshKey(c, res.SSH)
		}
	}

	p.heldElsewhere(res.SSH)

	if len(res.SSH.Keys.Hardware) > 0 {
		p.head("\nHARDWARE KEYS")
		for _, loc := range res.SSH.Keys.Hardware {
			p.styled(faint, "  %s: useless without the physical key. Not counted.", p.path(loc.Path))
		}
	}

	if len(awsDead)+len(ssoDead) > 0 {
		p.head("\nNOT USABLE")
		for _, c := range awsDead {
			p.styled(faint, "  %s: %s", p.awsTitle(c), c.Why)
		}
		for _, s := range ssoDead {
			text := "expired"
			if !s.Expires.IsZero() {
				text = "expired " + s.Expires.UTC().Format(dateForm)
			}
			p.styled(faint, "  %s: %s, and nothing stored here can renew it", p.ssoTitle(s), text)
		}
	}

	unread := res.SSH.Keys.Unreadable
	if len(unread)+len(res.Problems)+len(res.AWS.Processes)+len(res.GitHub.Keychain)+len(res.SSH.Subfolders) > 0 {
		p.head("\nCOULDN'T CHECK")
		for _, k := range res.GitHub.Keychain {
			who := ""
			if k.Host != "" {
				who += " for " + Clean(k.Host)
			}
			if k.User != "" {
				who += ", user " + Clean(k.User)
			}
			p.styled(yellow, "  GitHub CLI login%s: token held in the keychain, not checked", who)
		}
		for _, proc := range res.AWS.Processes {
			p.styled(yellow, "  %s: profile %s gets its keys from another program, which is never run", p.at(proc.Path, proc.Line), quote(proc.Profile))
		}
		for _, u := range unread {
			p.styled(yellow, "  %s: %s", p.at(u.Path, u.Line), u.Problem)
		}
		for _, pr := range res.Problems {
			p.styled(yellow, "  %s: %s", p.at(pr.Path, pr.Line), pr.Reason)
		}
		for i, name := range res.SSH.Subfolders {
			if i == 10 {
				p.styled(yellow, "  and %s inside ~/.ssh", plural(len(res.SSH.Subfolders)-10, "more folder"))
				break
			}
			p.styled(yellow, "  ~/.ssh/%s: a folder. Files in it are read only if the SSH config names them", Clean(name))
		}
	}

	p.line("")
	if verbose {
		p.styled(faint, "Ignored %s (harmless on their own).", plural(res.SSH.Keys.PublicKeys, "public key"))
		if n := res.SSH.Keys.KnownHosts; n > 0 {
			p.styled(faint, "known_hosts lists %s. It shows where this laptop connected, not which key opens what.", plural(n, "server key"))
		}
		if n := res.AWS.Placeholders + res.GitHub.Placeholders; n > 0 {
			p.styled(faint, "Ignored %s.", plural(n, "documentation example or placeholder", "documentation examples and placeholders"))
		}
		if n := res.AWS.Incomplete; n > 0 {
			p.styled(faint, "Ignored %s. A key ID alone is an identifier, not a secret.", plural(n, "incomplete AWS key pair"))
		}
		if n := res.GitHub.OtherHosts; n > 0 {
			p.styled(faint, "Ignored %s for hosts other than GitHub. They are out of scope.", plural(n, "stored login"))
		}
	}
	p.places("Checked", res.Checked)
	p.places("Not on this machine", res.Missing)
	p.line(Footer)
}

// places prints a list of the standard places, under a label.
func (p *printer) places(label string, paths []string) {
	if len(paths) == 0 {
		return
	}
	shown := make([]string, len(paths))
	for i, path := range paths {
		shown[i] = p.path(path)
	}
	p.styled(faint, "%s: %s", label, strings.Join(shown, ", "))
}

func (p *printer) awsLocation(l aws.Location) string {
	if l.Env != "" {
		return "the environment (" + Clean(l.Env) + ")"
	}
	return p.at(l.Path, l.Line)
}

func (p *printer) awsTitle(c aws.Credential) string {
	title := "AWS key"
	if c.KeyID != "" {
		title += " " + c.KeyID
	}
	if len(c.Profiles) > 0 {
		names := make([]string, len(c.Profiles))
		for i, n := range c.Profiles {
			names[i] = quote(n)
		}
		word := "profile"
		if len(names) > 1 {
			word = "profiles"
		}
		title += ", " + word + " " + strings.Join(names, ", ")
	}
	return title
}

func (p *printer) awsCredential(c aws.Credential) {
	p.title("%s", p.awsTitle(c))

	var kind string
	switch c.Origin {
	case aws.RoleCache:
		kind = "temporary key saved by the AWS CLI"
	case aws.LoginCache:
		kind = `temporary key saved by "aws login"`
	default:
		switch c.Kind {
		case aws.LongTerm:
			kind = "long-term key"
		case aws.Temporary:
			kind = "temporary key"
		default:
			kind = "key"
		}
	}
	p.detail("%s in %s", kind, p.awsLocation(c.Locations[0]))
	if c.Kind == aws.Other {
		p.unsure("its ID isn't in the format AWS uses, so it may belong to another service")
	}
	for _, l := range c.Locations[1:] {
		p.detail("same key also in %s", p.awsLocation(l))
	}
	switch {
	case c.Expired:
		// Listed as usable only because it can be renewed.
		p.detail("expired %s, but the refresh token stored beside it may still renew it without the user", c.Expires.UTC().Format(dateForm+" 15:04 UTC"))
	case !c.Expires.IsZero():
		p.detail("expires %s", c.Expires.UTC().Format(dateForm+" 15:04 UTC"))
		if c.Renewable {
			p.detail("the refresh token stored beside it may renew it without the user")
		}
	case c.Kind == aws.Temporary:
		p.unsure("its expiry isn't stored, so it may already have expired")
	}
	if c.Role != nil {
		p.detail("it is a session of %s", role(c.Role.Name, c.Role.Account))
	} else if c.Account != "" {
		if c.AccountGuessed {
			p.unsure("account %s (guessed from the key ID)", account(c.Account))
		} else {
			p.detail("account %s", account(c.Account))
		}
	}
	p.roles(c.Roles)
	p.unsure(unknownReach)
}

func (p *printer) roles(roles []aws.Role) {
	for i, r := range roles {
		if i == 10 {
			p.detail("and %d more", len(roles)-10)
			break
		}
		text := "can become " + role(r.Name, r.Account)
		// Via is "account/name". Role names hold no "/".
		if _, via, ok := strings.Cut(r.Via, "/"); ok {
			text += " through role " + Clean(via)
		}
		text += fmt.Sprintf(" (configured: profile %s, %s)", quote(r.Profile), p.at(r.Path, r.Line))
		if r.MFA {
			text += ". MFA is set locally; the role may not enforce it"
		}
		p.detail("%s", text)
	}
}

func (p *printer) ssoTitle(s aws.SSOSession) string {
	title := "AWS SSO sign-in"
	if s.Name != "" {
		title += " " + quote(s.Name)
	}
	if s.Host != "" {
		title += " (" + Clean(s.Host) + ")"
	}
	return title
}

func (p *printer) ssoSession(s aws.SSOSession) {
	p.title("%s", p.ssoTitle(s))
	switch {
	case s.Expires.IsZero():
		p.detail("saved in %s. Its expiry isn't stored", p.path(s.Path))
	case s.Expired:
		// Listed as usable only because it can be renewed.
		p.detail("saved in %s. Its access token expired %s, but the refresh token stored beside it may still renew it without the user", p.path(s.Path), s.Expires.UTC().Format(dateForm+" 15:04 UTC"))
	default:
		p.detail("saved in %s, valid until %s", p.path(s.Path), s.Expires.UTC().Format(dateForm+" 15:04 UTC"))
		if s.Renewable {
			p.detail("the refresh token stored beside it may renew it without the user")
		}
	}
	for i, r := range s.Roles {
		if i == 10 {
			p.detail("and %d more", len(s.Roles)-10)
			break
		}
		p.detail("opens at least %s (configured: profile %s, %s)", role(r.Name, r.Account), quote(r.Profile), p.at(r.Path, r.Line))
	}
	p.roles(s.Chain)
	p.unsure("the sign-in may allow more than the config lists")
}

var tokenKinds = map[github.Kind][2]string{
	github.Classic:         {"GitHub classic personal token", "long-lived"},
	github.FineGrained:     {"GitHub fine-grained personal token", "lasts up to a year, or has no expiry"},
	github.OAuth:           {"GitHub OAuth token", "the kind GitHub CLI stores; long-lived"},
	github.AppUser:         {"GitHub App user token", "this kind normally lasts 8 hours"},
	github.AppInstallation: {"GitHub App installation token", "this kind lasts 1 hour"},
	github.Refresh:         {"GitHub refresh token", "this kind lasts 6 months"},
	github.OldStyle:        {"GitHub old-style token", "its lifetime can't be told from the token"},
	github.Unknown:         {"GitHub token of an unrecognised kind", "its lifetime can't be told from the token"},
	github.Password:        {"GitHub stored password", "not shaped like a token"},
}

func (p *printer) githubLocation(l github.Location) string {
	if l.Env != "" {
		return "the environment (" + Clean(l.Env) + ")"
	}
	return p.at(l.Path, l.Line)
}

func (p *printer) token(t github.Token) {
	kind := tokenKinds[t.Kind]
	title := kind[0]
	if t.Host != "" {
		title += " for " + Clean(t.Host)
	}
	if t.User != "" {
		title += ", user " + Clean(t.User)
	}
	p.title("%s", title)
	p.detail("in %s", p.githubLocation(t.Locations[0]))
	for _, l := range t.Locations[1:] {
		p.detail("same token also in %s", p.githubLocation(l))
	}
	life := kind[1]
	if host := strings.ToLower(t.Host); t.Kind == github.Password && (host == "" || host == "github.com" || strings.HasSuffix(host, ".github.com")) {
		life += ". GitHub stopped accepting passwords for git in 2021"
	}
	p.detail("%s", life)
	p.unsure("what it opens: unknown offline")
}

// hostName returns how a host is shown: its real name, and its alias if that
// differs.
func hostName(h sshscan.Host) string {
	if h.Pattern {
		return "any host matching " + Clean(h.Alias)
	}
	name := Clean(h.HostName)
	if h.Port != "" && h.Port != "22" {
		name += ":" + Clean(h.Port)
	}
	if !strings.EqualFold(h.Alias, h.HostName) {
		name += " (alias " + Clean(h.Alias) + ")"
	}
	return name
}

func (p *printer) sshKey(c keyfile.Credential, res sshscan.Result) {
	p.title("SSH key %s", p.path(c.Locations[0].Path))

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
	p.detail("%s, %s, %s", keyType, lock, fp)

	for _, loc := range c.Locations[1:] {
		p.detail("same key also at %s", p.path(loc.Path))
	}
	if c.Cert != nil {
		p.detail("%s", certLine(c.Cert, p.now))
	}

	here := map[string]bool{}
	for _, loc := range c.Locations {
		here[loc.Path] = true
	}
	byAlias := map[string]sshscan.Host{}
	for _, h := range res.Hosts {
		if _, dup := byAlias[h.Alias]; !dup {
			byAlias[h.Alias] = h
		}
	}
	// The line for "every host" comes first, so that a long list can't hide it.
	hosts := make([]sshscan.Host, 0, len(res.Hosts))
	for _, h := range res.Hosts {
		if h.Everywhere {
			hosts = append(hosts, h)
		}
	}
	for _, h := range res.Hosts {
		if !h.Everywhere {
			hosts = append(hosts, h)
		}
	}
	shown := 0
	total := 0
	for _, h := range hosts {
		for _, use := range h.Keys {
			if use.State != sshscan.Here || !here[use.File] {
				continue
			}
			total++
			if shown == 10 {
				continue
			}
			shown++
			var text string
			switch {
			case h.Everywhere:
				text = "is offered to every host ssh connects to"
			case h.GitHub && use.Guessed:
				text = "may open GitHub over SSH"
			case h.GitHub:
				text = "opens GitHub over SSH"
			case use.Guessed:
				text = "may open " + hostName(h)
			default:
				text = "opens " + hostName(h)
			}
			if h.User != "" && !h.GitHub && !h.Pattern {
				text += " as " + Clean(h.User)
			}
			if len(h.Jumps) > 0 {
				hops := make([]string, len(h.Jumps))
				for i, j := range h.Jumps {
					hops[i] = Clean(j)
					// A jump is shown by its real name, when the config gives one.
					if jh, ok := byAlias[j]; ok && j != secret.HiddenName && !jh.Pattern && jh.HostName != "" {
						hops[i] = Clean(jh.HostName)
					}
				}
				text += " through " + strings.Join(hops, ", then ")
			}
			if use.Guessed {
				text += " (guessed: the config names no key, and ssh tries this default name)"
			} else {
				text += " (configured: " + p.at(use.Path, use.Line) + ")"
			}
			if h.GitHub {
				text += ". What it reaches there: unknown offline"
			}
			if use.Guessed || h.GitHub {
				p.unsure("%s", text)
			} else {
				p.detail("%s", text)
			}
		}
	}
	if total > shown {
		p.detail("and %d more", total-shown)
	}
	if total == 0 {
		named := ""
		for _, use := range res.InSkippedMatch {
			if use.State == sshscan.Here && here[use.File] {
				named = p.at(use.Path, use.Line)
				break
			}
		}
		if named != "" {
			p.unsure("what it opens: unknown. A Match block that was skipped names it (%s)", named)
		} else {
			p.unsure("what it opens: unknown. No config line that was read names it")
		}
	}
	for _, n := range c.Notes {
		p.detail("note: %s", noteText(p.home, n))
	}
}

// heldElsewhere lists hosts whose configured key is only a public half here.
func (p *printer) heldElsewhere(res sshscan.Result) {
	first := true
	for _, h := range res.Hosts {
		for _, use := range h.Keys {
			if use.State != sshscan.HeldElsewhere {
				continue
			}
			if first {
				p.head("\nPRIVATE HALF HELD ELSEWHERE")
				first = false
			}
			p.line("  %s uses %s, a public key. The private half is not in a file here: a password manager or ssh-agent may hold it.", hostName(h), p.path(use.File))
		}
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
		return fmt.Sprintf("has a certificate for %s, expired %s", users, expiry.Format(dateForm))
	}
	return fmt.Sprintf("has a certificate for %s, valid until %s", users, expiry.Format(dateForm))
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

// plural returns "1 thing" or "3 things". A third argument gives an
// irregular plural.
func plural(n int, noun string, irregular ...string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	if len(irregular) > 0 {
		return fmt.Sprintf("%d %s", n, irregular[0])
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
