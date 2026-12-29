// Package github finds GitHub tokens.
//
// A GitHub token has no public half: the whole token is the secret. Offline,
// what a token can reach is unknown.
package github

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/secret"
)

// Location is where a token was found: a file and line, or a variable in the
// environment.
type Location struct {
	Path string
	Line int
	Env  string
}

// Kind is the kind of a token, read from its prefix.
type Kind int

const (
	// Unknown is a token in a GitHub-specific place with no known prefix.
	Unknown Kind = iota
	Classic
	FineGrained
	OAuth
	AppUser
	AppInstallation
	Refresh
	// OldStyle is a 40-character hexadecimal token, the format used before
	// prefixes. It counts only in a GitHub-specific place.
	OldStyle
	// Password is something stored as a password for a GitHub host that
	// doesn't look like a token.
	Password
)

var prefixes = []struct {
	prefix string
	kind   Kind
}{
	{"github_pat_", FineGrained},
	{"ghp_", Classic},
	{"gho_", OAuth},
	{"ghu_", AppUser},
	{"ghs_", AppInstallation},
	{"ghr_", Refresh},
}

// Token is one GitHub token, however many places hold it.
type Token struct {
	Kind Kind
	// Host is the GitHub host the token is stored for, or "".
	Host string
	// User is the account name stored with the token, or "".
	User      string
	Locations []Location

	sec secret.Secret
}

// KeychainLogin is a GitHub CLI login whose token is not in the file. It is
// probably in the operating system's keychain, which is never opened.
type KeychainLogin struct {
	Host string
	User string
	Location
}

// Result is what the GitHub finder found.
type Result struct {
	Tokens   []Token
	Keychain []KeychainLogin
	// Placeholders counts filler values such as "<token>".
	Placeholders int
	// OtherHosts counts stored logins for hosts that aren't GitHub. They
	// are out of scope and are not read further.
	OtherHosts int
}

var (
	// Enterprise accounts can have an underscore in the name.
	userShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$`)
	hostShape = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$`)
	hex40     = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

func prefixOf(s string) (string, Kind) {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p.prefix) {
			return p.prefix, p.kind
		}
	}
	return "", Unknown
}

func secretPrefix(s secret.Secret) (string, Kind) {
	for _, p := range prefixes {
		if s.HasPrefix(p.prefix) {
			return p.prefix, p.kind
		}
	}
	return "", Unknown
}

// notUsers are words that tools put in the user name field of a stored
// login when the token alone identifies the account.
var notUsers = map[string]bool{"x-access-token": true, "x-oauth-basic": true, "oauth2": true, "token": true, "git": true}

// cleanUser returns a stored account name only if it looks like one. A
// token is sometimes stored in the user name field, and must never be shown.
func cleanUser(u string) string {
	if hex40.MatchString(u) || secret.LooksLikeSecret(u) || !userShape.MatchString(u) || notUsers[strings.ToLower(u)] {
		return ""
	}
	return u
}

// cleanHost returns a stored host name only if it looks like one, for the
// same reason.
func cleanHost(h string) string {
	if hex40.MatchString(h) || secret.LooksLikeSecret(h) || !hostShape.MatchString(h) {
		return ""
	}
	return strings.ToLower(h)
}

const (
	// maxLogins is how many tokens and keychain logins are kept.
	maxLogins = 2000
	// maxWork is how many entries of one file are looked at. A YAML file
	// can repeat itself through aliases, far beyond its size on disk.
	maxWork = 50000
)

type finder struct {
	r     *scan.Reader
	res   Result
	hosts map[string]bool // hosts the GitHub CLI is logged in to
	work  int
}

// room reports whether another login may be kept. When the limit is hit it
// records that once, against path.
func (f *finder) room(path string) bool {
	if f.work++; f.work > maxWork {
		f.r.AddProblem(path, 0, "is too large to read in full; the rest was not read")
		return false
	}
	if len(f.res.Tokens)+len(f.res.Keychain) >= maxLogins {
		f.r.AddProblem(path, 0, "holds more than 2,000 logins; the rest were not read")
		return false
	}
	return true
}

func (f *finder) isGitHub(host string) bool {
	host = strings.ToLower(host)
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return host == "github.com" || strings.HasSuffix(host, ".github.com") || host == "ghcr.io" || f.hosts[host]
}

// Find reads the standard GitHub locations.
func Find(r *scan.Reader) Result {
	f := &finder{r: r, hosts: map[string]bool{}}
	home := r.Home()
	config := filepath.Join(home.Dir, ".config")
	if x := home.Env["XDG_CONFIG_HOME"]; x != "" {
		config = x
	}
	ghDir := filepath.Join(config, "gh")
	if d := home.Env["GH_CONFIG_DIR"]; d != "" {
		ghDir = d
	}

	f.readHosts(filepath.Join(ghDir, "hosts.yml"))
	f.readGitCredentials(filepath.Join(home.Dir, ".git-credentials"))
	f.readGitCredentials(filepath.Join(config, "git", "credentials"))
	f.readNetrc(filepath.Join(home.Dir, ".netrc"))
	for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if v := home.Env[name]; v != "" {
			f.add(secret.New([]byte(v)), "", "", Location{Env: name}, true)
		}
	}

	// The secrets were needed only to tell two copies of one token apart.
	for i := range f.res.Tokens {
		f.res.Tokens[i].sec = secret.Secret{}
	}
	return f.res
}

// add records a token. specific says the place is GitHub-specific, where an
// old-style or unrecognised value still counts as a token.
func (f *finder) add(sec secret.Secret, host, user string, loc Location, specific bool) {
	if sec.IsZero() {
		return
	}
	prefix, kind := secretPrefix(sec)
	switch {
	case sec.IsPlaceholder() || prefix != "" && sec.TrimPrefix(prefix).IsPlaceholder():
		f.res.Placeholders++
		return
	case kind != Unknown:
	case !specific:
		return
	case sec.IsHex(40):
		kind = OldStyle
	}
	f.merge(Token{Kind: kind, Host: cleanHost(host), User: cleanUser(user), Locations: []Location{loc}, sec: sec})
}

func (f *finder) merge(t Token) {
	for i := range f.res.Tokens {
		have := &f.res.Tokens[i]
		if !have.sec.Equal(t.sec) {
			continue
		}
		dup := false
		for _, l := range have.Locations {
			dup = dup || l == t.Locations[0]
		}
		if !dup {
			have.Locations = append(have.Locations, t.Locations...)
		}
		if have.Host == "" {
			have.Host = t.Host
		}
		if have.User == "" {
			have.User = t.User
		}
		return
	}
	f.res.Tokens = append(f.res.Tokens, t)
}

// readHosts reads the GitHub CLI's hosts.yml.
func (f *finder) readHosts(path string) {
	file, status := f.r.ReadKnown(path)
	if status != scan.OK {
		return
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(file.Data, &doc); err != nil {
		// The library's message can quote the file, so it is never shown.
		f.r.AddProblem(path, 0, "isn't valid YAML")
		return
	}
	root := deref(&doc)
	if root != nil && root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = deref(root.Content[0])
	}
	if root == nil || root.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if !f.room(path) {
			return
		}
		host := root.Content[i].Value
		entry := deref(root.Content[i+1])
		if entry == nil || entry.Kind != yaml.MappingNode {
			continue
		}
		if h := cleanHost(host); h != "" {
			f.hosts[h] = true
		}
		type user struct {
			name  string
			token *yaml.Node
		}
		var (
			topUser  string
			topToken *yaml.Node
			users    []user
		)
		for j := 0; j+1 < len(entry.Content); j += 2 {
			key, val := entry.Content[j].Value, deref(entry.Content[j+1])
			if val == nil {
				continue
			}
			switch key {
			case "user":
				if val.Kind == yaml.ScalarNode {
					topUser = val.Value
				}
			case "oauth_token":
				if val.Kind == yaml.ScalarNode && val.Value != "" {
					topToken = val
				}
			case "users":
				if val.Kind != yaml.MappingNode {
					continue
				}
				for k := 0; k+1 < len(val.Content); k += 2 {
					u := user{name: val.Content[k].Value}
					if m := deref(val.Content[k+1]); m != nil && m.Kind == yaml.MappingNode {
						for n := 0; n+1 < len(m.Content); n += 2 {
							tok := deref(m.Content[n+1])
							if m.Content[n].Value == "oauth_token" && tok != nil && tok.Kind == yaml.ScalarNode && tok.Value != "" {
								u.token = tok
							}
						}
					}
					users = append(users, u)
				}
			}
		}

		// A login with no token in the file: the token is probably in the
		// keychain. The keychain is never opened.
		line := root.Content[i].Line
		keychain := func(name string) {
			f.res.Keychain = append(f.res.Keychain, KeychainLogin{Host: cleanHost(host), User: cleanUser(name), Location: Location{Path: path, Line: line}})
		}
		if topToken != nil {
			f.add(secret.New([]byte(topToken.Value)), host, topUser, Location{Path: path, Line: topToken.Line}, true)
		}
		for _, u := range users {
			if !f.room(path) {
				return
			}
			switch {
			case u.token != nil:
				f.add(secret.New([]byte(u.token.Value)), host, u.name, Location{Path: path, Line: u.token.Line}, true)
			case topToken != nil && u.name == topUser:
				// The token above is this user's.
			default:
				keychain(u.name)
			}
		}
		if len(users) == 0 && topToken == nil {
			keychain(topUser)
		}
	}
}

// deref follows YAML aliases, a few levels at most.
func deref(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 8; i++ {
		n = n.Alias
	}
	return n
}

// stored handles one stored login for a host, from .git-credentials or .netrc.
func (f *finder) stored(host, user string, pass secret.Secret, loc Location) {
	github := f.isGitHub(host)
	_, passKind := secretPrefix(pass)
	_, userKind := prefixOf(user)
	switch {
	case passKind != Unknown:
		f.add(pass, host, user, loc, true)
	case userKind != Unknown:
		// The token is stored as the user name, a common habit.
		f.add(secret.New([]byte(user)), host, "", loc, true)
	case !github:
		f.res.OtherHosts++
	case pass.IsHex(40):
		f.add(pass, host, user, loc, true)
	case hex40.MatchString(user):
		f.add(secret.New([]byte(user)), host, "", loc, true)
	case pass.IsZero():
	case pass.IsPlaceholder():
		f.res.Placeholders++
	default:
		// The user name is left out: with nothing token-shaped on the line,
		// there is no telling which of the two fields holds the secret.
		f.merge(Token{Kind: Password, Host: cleanHost(host), Locations: []Location{loc}, sec: pass})
	}
}

// readGitCredentials reads a file written by git's "store" credential helper:
// one address per line, with the user name and password inside it.
func (f *finder) readGitCredentials(path string) {
	file, status := f.r.ReadKnown(path)
	if status != scan.OK {
		return
	}
	for i, line := range strings.Split(string(file.Data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if !f.room(path) {
			return
		}
		u, err := url.Parse(line)
		if err != nil || u.Host == "" {
			// url.Parse quotes the line in its error, so the error is dropped.
			f.r.AddProblem(path, i+1, "not a valid stored login")
			continue
		}
		if u.User == nil {
			continue
		}
		pass, _ := u.User.Password()
		f.stored(u.Host, u.User.Username(), secret.New([]byte(pass)), Location{Path: path, Line: i + 1})
	}
}

// readNetrc reads a .netrc file. Words may be spread over lines in any way,
// a line that starts with # is a comment, and "default" stands for every
// host that has no entry of its own.
func (f *finder) readNetrc(path string) {
	file, status := f.r.ReadKnown(path)
	if status != scan.OK {
		return
	}
	var (
		host, user string
		pass       secret.Secret
		line       int
		open       bool
		pending    string // the keyword whose value comes next
		inMacro    bool
		full       bool
	)
	flush := func() {
		if open && !full {
			if f.room(path) {
				f.stored(host, user, pass, Location{Path: path, Line: line})
			} else {
				full = true
			}
		}
		host, user, pass, open = "", "", secret.Secret{}, false
	}
	for i, raw := range strings.Split(string(file.Data), "\n") {
		trimmed := strings.TrimSpace(raw)
		if inMacro {
			// A macro runs to the next empty line. It is never run here.
			inMacro = trimmed != ""
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, w := range netrcWords(raw) {
			if pending != "" {
				switch pending {
				case "machine":
					host = w
				case "login":
					user = w
				case "password":
					pass = secret.New([]byte(w))
				case "macdef":
					inMacro = true
				}
				pending = ""
				if inMacro {
					break
				}
				continue
			}
			switch w {
			case "machine":
				flush()
				open, line, pending = true, i+1, w
			case "default":
				flush()
				open, line = true, i+1
			case "login", "password", "account":
				pending = w
			case "macdef":
				flush()
				pending = w
			}
		}
	}
	flush()
}

func netrcWords(line string) []string {
	var out []string
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimSpace(line) {
		if line[0] == '"' {
			end := strings.IndexByte(line[1:], '"')
			if end < 0 {
				out = append(out, line[1:])
				break
			}
			out = append(out, line[1:1+end])
			line = line[end+2:]
			continue
		}
		end := strings.IndexAny(line, " \t\r")
		if end < 0 {
			out = append(out, line)
			break
		}
		out = append(out, line[:end])
		line = line[end:]
	}
	return out
}
