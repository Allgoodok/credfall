// Package share replaces every real name in a result with a placeholder, so
// that a screenshot of it gives nothing away.
//
// It works on what the finders found, before anything is worded. Whatever is
// shown afterwards, as text, as JSON or as a picture, holds only placeholders.
// The same name always gets the same placeholder, so the result keeps its
// shape: the same credentials, the same doors, the same counts.
package share

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Allgoodok/credfall/internal/keyfile"
	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/scan/aws"
	"github.com/Allgoodok/credfall/internal/scan/finders"
	"github.com/Allgoodok/credfall/internal/scan/github"
	sshscan "github.com/Allgoodok/credfall/internal/scan/ssh"
	"github.com/Allgoodok/credfall/internal/secret"
)

// HiddenFingerprint stands in for the fingerprint of a key. A fingerprint is
// public, and for that reason it can be looked up.
const HiddenFingerprint = "SHA256:(hidden)"

// standardFiles are the paths under the home directory that every machine
// has in the same place. They say nothing about their owner and are kept.
var standardFiles = map[string]bool{
	".aws/config": true, ".aws/credentials": true,
	".config/gh/hosts.yml": true, ".git-credentials": true, ".config/git/credentials": true, ".netrc": true,
	".ssh/config": true, ".ssh/known_hosts": true, ".ssh/authorized_keys": true,
}

// standardDirs are the folders that are kept. A file with a name of its own
// inside one of them keeps the folder and loses the name.
var standardDirs = map[string]bool{
	".": true, ".ssh": true, ".aws": true, ".aws/sso/cache": true, ".aws/cli/cache": true, ".aws/login/cache": true,
	".config/gh": true, ".config/git": true,
}

func init() {
	// The names ssh tries by default, with their public halves.
	for _, name := range []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk", "id_dsa"} {
		for _, suffix := range []string{"", ".pub", "-cert.pub"} {
			standardFiles[".ssh/"+name+suffix] = true
		}
	}
}

// keptEndings are the endings of a file name that say what kind of file it
// is. They are kept, longest first.
var keptEndings = []string{"-cert.pub", ".pub", ".json", ".pem", ".ppk", ".yml", ".yaml"}

type namer struct {
	home  string
	names map[string]map[string]string
	paths map[string]string
	// files counts the made-up file names given out so far.
	files int
}

// name returns the placeholder for a name of one kind, such as "host-2".
func (n *namer) name(kind, real string) string {
	// A name that was hidden already is not a real name.
	if real == "" || real == secret.HiddenName {
		return real
	}
	if n.names[kind] == nil {
		n.names[kind] = map[string]string{}
	}
	if p, ok := n.names[kind][real]; ok {
		return p
	}
	p := fmt.Sprintf("%s-%d", kind, len(n.names[kind])+1)
	n.names[kind][real] = p
	return p
}

// account returns a made-up account number. Twelve digits, so that it is
// shown the way a real one is.
func (n *namer) account(real string) string {
	if real == "" {
		return ""
	}
	p := n.name("account", real)
	return fmt.Sprintf("%012s", strings.TrimPrefix(p, "account-"))
}

// publicHosts are GitHub's own host names. Everybody's files name those, so
// they are kept. Any other name is the user's, even one that ends in
// github.com: "work.github.com" is a common alias for a second account.
var publicHosts = map[string]bool{
	"github.com": true, "gist.github.com": true, "api.github.com": true, "ssh.github.com": true,
	"uploads.github.com": true, "ghcr.io": true,
}

// publicHost reports whether a host name is one of GitHub's own, with or
// without a port.
func publicHost(h string) bool {
	h = strings.ToLower(h)
	if publicHosts[h] {
		return true
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		return publicHosts[h[:i]]
	}
	return false
}

func (n *namer) host(real string) string {
	if publicHost(real) {
		return real
	}
	// Host names are compared without regard to case.
	return n.name("host", strings.ToLower(real))
}

// path returns the placeholder for a path. Standard paths are kept. Any
// other file keeps its folder, if that is a standard one, and gets a made-up
// name.
func (n *namer) path(real string) string {
	if real == "" {
		return ""
	}
	if p, ok := n.paths[real]; ok {
		return p
	}
	rel, inside := "", false
	if r, err := filepath.Rel(n.home, real); err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		rel, inside = filepath.ToSlash(r), true
	}
	if inside && (standardFiles[rel] || standardDirs[rel]) {
		n.paths[real] = real
		return real
	}
	n.files++
	name := fmt.Sprintf("file-%d", n.files)
	for _, ending := range keptEndings {
		if strings.HasSuffix(real, ending) {
			name += ending
			break
		}
	}
	p := "/…/" + name
	if inside {
		dir := "…"
		if d := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rel))); standardDirs[d] {
			dir = d
		}
		p = filepath.Join(n.home, filepath.FromSlash(dir), name)
	}
	n.paths[real] = p
	return p
}

// Apply returns a copy of res with every real name replaced: profiles, roles,
// accounts, sessions, hosts, users, patterns, folders, file names that aren't
// standard, key IDs and fingerprints. Nothing else changes.
func Apply(res finders.Results) finders.Results {
	n := &namer{home: res.Home, names: map[string]map[string]string{}, paths: map[string]string{}}
	res.AWS = n.aws(res.AWS)
	res.GitHub = n.github(res.GitHub)
	res.SSH = n.ssh(res.SSH)

	problems := make([]scan.Problem, len(res.Problems))
	for i, p := range res.Problems {
		p.Path = n.path(p.Path)
		problems[i] = p
	}
	res.Problems = problems
	res.Checked = n.pathList(res.Checked)
	res.Missing = n.pathList(res.Missing)
	return res
}

func (n *namer) pathList(in []string) []string {
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = n.path(p)
	}
	return out
}

func (n *namer) nameList(kind string, in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = n.name(kind, v)
	}
	return out
}

// ---- AWS ----

func (n *namer) awsLocation(l aws.Location) aws.Location {
	l.Path = n.path(l.Path)
	return l
}

func (n *namer) awsRole(r aws.Role) aws.Role {
	r.Account = n.account(r.Account)
	r.Name = n.name("role", r.Name)
	r.Profile = n.name("profile", r.Profile)
	// Via is "account/name". Role names hold no "/".
	if acct, name, ok := strings.Cut(r.Via, "/"); ok {
		r.Via = n.account(acct) + "/" + n.name("role", name)
	}
	r.Location = n.awsLocation(r.Location)
	return r
}

func (n *namer) awsRoles(in []aws.Role) []aws.Role {
	out := make([]aws.Role, len(in))
	for i, r := range in {
		out[i] = n.awsRole(r)
	}
	return out
}

func (n *namer) aws(res aws.Result) aws.Result {
	creds := make([]aws.Credential, len(res.Credentials))
	for i, c := range res.Credentials {
		// The key ID keeps its prefix, which says only what kind of key it is.
		if at := strings.Index(c.KeyID, "…"); at >= 0 {
			c.KeyID = c.KeyID[:at+len("…")]
		} else {
			c.KeyID = ""
		}
		c.Account = n.account(c.Account)
		if c.Role != nil {
			role := n.awsRole(*c.Role)
			c.Role = &role
		}
		c.Profiles = n.nameList("profile", c.Profiles)
		locations := make([]aws.Location, len(c.Locations))
		for j, l := range c.Locations {
			locations[j] = n.awsLocation(l)
		}
		c.Locations = locations
		c.Roles = n.awsRoles(c.Roles)
		creds[i] = c
	}
	res.Credentials = creds

	sessions := make([]aws.SSOSession, len(res.SSO))
	for i, s := range res.SSO {
		s.Name = n.name("session", s.Name)
		s.Host = n.host(s.Host)
		s.Location = n.awsLocation(s.Location)
		roles := make([]aws.SSORole, len(s.Roles))
		for j, r := range s.Roles {
			r.Account = n.account(r.Account)
			r.Name = n.name("role", r.Name)
			r.Profile = n.name("profile", r.Profile)
			r.Location = n.awsLocation(r.Location)
			roles[j] = r
		}
		s.Roles = roles
		s.Chain = n.awsRoles(s.Chain)
		sessions[i] = s
	}
	res.SSO = sessions

	processes := make([]aws.Process, len(res.Processes))
	for i, p := range res.Processes {
		p.Profile = n.name("profile", p.Profile)
		p.Location = n.awsLocation(p.Location)
		processes[i] = p
	}
	res.Processes = processes
	return res
}

// ---- GitHub ----

func (n *namer) github(res github.Result) github.Result {
	tokens := make([]github.Token, len(res.Tokens))
	for i, t := range res.Tokens {
		t.Host = n.host(t.Host)
		t.User = n.name("user", t.User)
		locations := make([]github.Location, len(t.Locations))
		for j, l := range t.Locations {
			l.Path = n.path(l.Path)
			locations[j] = l
		}
		t.Locations = locations
		tokens[i] = t
	}
	res.Tokens = tokens

	logins := make([]github.KeychainLogin, len(res.Keychain))
	for i, k := range res.Keychain {
		k.Host = n.host(k.Host)
		k.User = n.name("user", k.User)
		k.Path = n.path(k.Path)
		logins[i] = k
	}
	res.Keychain = logins
	return res
}

// ---- SSH ----

func (n *namer) keyUses(in []sshscan.KeyUse) []sshscan.KeyUse {
	out := make([]sshscan.KeyUse, len(in))
	for i, u := range in {
		u.File = n.path(u.File)
		u.Path = n.path(u.Path)
		out[i] = u
	}
	return out
}

func (n *namer) ssh(res sshscan.Result) sshscan.Result {
	keys := make([]keyfile.Credential, len(res.Keys.Credentials))
	for i, c := range res.Keys.Credentials {
		if c.Fingerprint != "" {
			c.Fingerprint = HiddenFingerprint
		}
		locations := make([]keyfile.Location, len(c.Locations))
		for j, l := range c.Locations {
			l.Path = n.path(l.Path)
			locations[j] = l
		}
		c.Locations = locations
		if c.Cert != nil {
			cert := *c.Cert
			cert.Principals = n.nameList("user", cert.Principals)
			c.Cert = &cert
		}
		notes := make([]keyfile.Note, len(c.Notes))
		for j, note := range c.Notes {
			note.Path = n.path(note.Path)
			notes[j] = note
		}
		c.Notes = notes
		keys[i] = c
	}
	res.Keys.Credentials = keys

	hardware := make([]keyfile.Location, len(res.Keys.Hardware))
	for i, l := range res.Keys.Hardware {
		l.Path = n.path(l.Path)
		hardware[i] = l
	}
	res.Keys.Hardware = hardware

	unreadable := make([]keyfile.Unread, len(res.Keys.Unreadable))
	for i, u := range res.Keys.Unreadable {
		u.Path = n.path(u.Path)
		unreadable[i] = u
	}
	res.Keys.Unreadable = unreadable

	hosts := make([]sshscan.Host, len(res.Hosts))
	for i, h := range res.Hosts {
		switch {
		case h.Everywhere:
			// "*" is not a name.
		case h.Pattern:
			h.Alias = n.name("pattern", h.Alias)
		default:
			h.Alias = n.host(h.Alias)
		}
		h.HostName = n.host(h.HostName)
		h.User = n.name("user", h.User)
		h.Path = n.path(h.Path)
		h.Keys = n.keyUses(h.Keys)
		jumps := make([]string, len(h.Jumps))
		for j, jump := range h.Jumps {
			jumps[j] = n.host(jump)
		}
		h.Jumps = jumps
		hosts[i] = h
	}
	res.Hosts = hosts
	res.InSkippedMatch = n.keyUses(res.InSkippedMatch)
	res.Subfolders = n.nameList("folder", res.Subfolders)
	return res
}
