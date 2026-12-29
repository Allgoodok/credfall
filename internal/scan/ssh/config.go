package ssh

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/Allgoodok/credfall/internal/scan"
)

const (
	// maxIncludeDepth is how deep Include files may nest.
	maxIncludeDepth = 5
	// maxHosts is how many named hosts are worked out. No real config comes
	// close, and a hostile one must not be able to stall the scan.
	maxHosts = 2000
	// maxSteps is how many config lines are read to work out one host,
	// counting a line again each time an Include repeats it.
	maxSteps = 200000
	// maxWork is the total work allowed for the whole config: lines read
	// and characters compared, over all hosts.
	maxWork = 300_000_000
	// maxName is the longest host name that is read. DNS allows 253.
	maxName = 255
	// maxJumps is how many jump hosts are followed on the way to one host.
	// Without a limit, one line that names a thousand hops for every host
	// gives a million links.
	maxJumps = 16
)

// directive is one line of an SSH config file. Nothing in it is ever run.
type directive struct {
	key  string // lower case
	args []string
	line int
	// subs are the files an Include line brings in, found once when the
	// file is loaded.
	subs []*configFile
}

type configFile struct {
	path  string
	lines []directive
}

// settings is what the config says for one host.
type settings struct {
	hostName       string
	user           string
	port           string
	identitiesOnly bool
	proxyJump      string
	proxyCommand   bool
	// everywhere are the keys named under "Host *" or "Match all". They
	// are also in identities.
	everywhere []identity
	identities []identity
	seen       map[string]bool
}

type identity struct {
	raw  string
	path string
	line int
}

// config holds every SSH config file that was read.
type config struct {
	r      *scan.Reader
	home   string
	sshDir string
	root   *configFile
	files  map[string]*configFile // by real path
	// byPath holds the files already loaded, by the path that was asked for.
	byPath map[string]*configFile
	// globbed holds the paths each Include pattern expanded to.
	globbed map[string][]string
	// skipped are the keys named in Match blocks that were not read.
	skipped []identity
	// longNames is true once a host name over the limit has been reported.
	longNames bool
	// refused holds Include patterns already reported as out of bounds.
	refused map[string]bool
	// steps counts the lines read for the host being worked out, and work
	// counts everything done so far.
	steps     int
	work      int
	overLimit bool
	// exhausted is true once maxWork is used up. No more hosts are read.
	exhausted bool
	// onRead is called with the bytes of each config file as it is read, so
	// that the file can also be searched for key material.
	onRead func(f scan.File)
}

// splitLine breaks a config line into a keyword and its arguments. Both
// "Key value" and "Key=value" are allowed.
func splitLine(line string) (string, []string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", nil
	}
	end := strings.IndexAny(line, " \t=")
	if end < 0 {
		return strings.ToLower(line), nil
	}
	key := strings.ToLower(line[:end])
	rest := strings.TrimLeft(line[end:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	return key, splitArgs(rest)
}

// splitArgs breaks the rest of a line into arguments the way ssh does.
// Single and double quotes group words and may start anywhere in an
// argument. A backslash keeps the quote, backslash or space after it. A #
// at the start of an argument begins a comment.
func splitArgs(s string) []string {
	var args []string
	for i := 0; ; {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || s[i] == '#' {
			return args
		}
		var b strings.Builder
		quote := byte(0)
	word:
		for ; i < len(s); i++ {
			c := s[i]
			switch {
			case c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"' || s[i+1] == '\\' || quote == 0 && s[i+1] == ' '):
				i++
				b.WriteByte(s[i])
			case quote == 0 && (c == ' ' || c == '\t'):
				break word
			case quote == 0 && (c == '"' || c == '\''):
				quote = c
			case c == quote:
				quote = 0
			default:
				b.WriteByte(c)
			}
		}
		args = append(args, b.String())
	}
}

// load reads a config file and the files it includes.
func (c *config) load(path string, depth int) *configFile {
	if cf, ok := c.byPath[path]; ok {
		return cf
	}
	f, status := c.r.Read(path)
	switch status {
	case scan.Duplicate:
		c.byPath[path] = c.files[f.Real]
		return c.files[f.Real]
	case scan.Skipped:
		c.byPath[path] = nil
		return nil
	}
	if c.onRead != nil {
		c.onRead(f)
	}
	cf := &configFile{path: path}
	c.files[f.Real] = cf
	c.byPath[path] = cf
	// inSkipped is true inside a Match block that is not read.
	inSkipped := false
	for i, raw := range strings.Split(string(f.Data), "\n") {
		key, args := splitLine(raw)
		if key == "" {
			continue
		}
		d := directive{key: key, args: args, line: i + 1}
		switch key {
		case "host":
			inSkipped = false
		case "identityfile":
			if inSkipped && len(args) > 0 {
				c.skipped = append(c.skipped, identity{raw: args[0], path: path, line: i + 1})
			}
		case "match":
			inSkipped = !isMatchAll(args)
			if !isMatchAll(args) {
				reason := `a "Match" block is skipped; only "Match all" is read`
				for _, a := range args {
					if strings.EqualFold(a, "exec") {
						reason = `"Match exec" is never run`
					}
				}
				c.r.AddProblem(path, i+1, reason)
			}
		case "include":
			if depth >= maxIncludeDepth {
				c.r.AddProblem(path, i+1, "Include goes more than 5 levels deep; not followed")
				break
			}
			for _, target := range c.includeTargets(args) {
				if sub := c.load(target, depth+1); sub != nil {
					d.subs = append(d.subs, sub)
				}
			}
		}
		cf.lines = append(cf.lines, d)
	}
	return cf
}

func isMatchAll(args []string) bool {
	return len(args) == 1 && strings.EqualFold(args[0], "all")
}

// includeTargets expands the arguments of an Include line into file paths.
// A path that isn't absolute is taken to be inside ~/.ssh.
func (c *config) includeTargets(args []string) []string {
	var out []string
	for _, a := range args {
		switch {
		case a == "~":
			a = c.home
		case strings.HasPrefix(a, "~/"):
			a = filepath.Join(c.home, a[2:])
		case !filepath.IsAbs(a):
			a = filepath.Join(c.sshDir, a)
		}
		matches, done := c.globbed[a]
		if !done {
			var wentOutside bool
			matches, wentOutside = c.r.Glob(a)
			if wentOutside {
				// Nothing there is listed, and no file name from there is shown.
				c.r.AddProblem(a, 0, "an Include points outside the directory given with --home; not followed")
			}
			c.globbed[a] = matches
		}
		out = append(out, matches...)
	}
	return out
}

// matchPattern reports whether name matches an SSH pattern, where * stands
// for any run of characters and ? for one.
//
// It never backtracks more than one star deep, so a hostile pattern can't
// make it slow.
func matchPattern(pattern, name string) bool {
	var work int
	return matchCounted(pattern, name, &work)
}

// matchCounted is matchPattern, adding the work it did to *work.
//
// Names are compared as written: ssh treats "Host DB" and "Host db" as two
// different hosts.
func matchCounted(pattern, name string, work *int) bool {
	p, n := 0, 0
	star, mark := -1, 0
	for n < len(name) {
		if *work++; *work > maxWork {
			return false
		}
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == name[n]) && pattern[p] != '*':
			p++
			n++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, n
			p++
		case star >= 0:
			mark++
			p, n = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// matchHost applies the patterns of one Host line. A pattern that starts with
// "!" rules a host out, whatever else matches.
func matchHost(patterns []string, name string) bool {
	var work int
	return matchHostCounted(patterns, name, &work)
}

func matchHostCounted(patterns []string, name string, work *int) bool {
	matched := false
	for _, p := range patterns {
		if strings.HasPrefix(p, "!") {
			if matchCounted(p[1:], name, work) {
				return false
			}
			continue
		}
		matched = matched || matchCounted(p, name, work)
	}
	return matched
}

func isWildcard(pattern string) bool { return strings.ContainsAny(pattern, "*?") }

// eval works out the settings for one host, the way ssh does: for each
// setting the first value found wins. IdentityFile is the exception and
// collects every value.
func (c *config) eval(alias string) settings {
	s := settings{seen: map[string]bool{}}
	c.steps = 0
	if c.root != nil {
		c.walk(c.root, alias, true, false, 0, &s)
	}
	if c.steps > maxSteps && !c.overLimit {
		c.overLimit = true
		c.r.AddProblem(c.root.path, 0, "Include lines repeat the same files too many times; not all were followed")
	}
	if c.work > maxWork && !c.exhausted {
		c.exhausted = true
		c.r.AddProblem(c.root.path, 0, "the SSH config is too large to work out in full; some hosts were not read")
	}
	return s
}

func (c *config) walk(f *configFile, alias string, active, never bool, depth int, s *settings) {
	// inDefault is true under "Host *" or "Match all", whose settings apply
	// to every host.
	inDefault := false
	for _, d := range f.lines {
		c.steps++
		c.work++
		if c.steps > maxSteps || c.work > maxWork {
			return
		}
		switch d.key {
		case "host":
			active = !never && matchHostCounted(d.args, alias, &c.work)
			inDefault = active && len(d.args) == 1 && d.args[0] == "*"
			continue
		case "match":
			active = !never && isMatchAll(d.args)
			inDefault = active
			continue
		case "include":
			if depth >= maxIncludeDepth {
				continue
			}
			for _, sub := range d.subs {
				// An included file starts in the state of the line that
				// includes it, and can't switch itself on if that line
				// is inactive.
				c.walk(sub, alias, active, never || !active, depth+1, s)
			}
			continue
		}
		if !active || len(d.args) == 0 {
			continue
		}
		if d.key == "identityfile" {
			id := identity{raw: d.args[0], path: f.path, line: d.line}
			s.identities = append(s.identities, id)
			if inDefault {
				s.everywhere = append(s.everywhere, id)
			}
			continue
		}
		key := d.key
		if key == "proxyjump" || key == "proxycommand" {
			// Whichever of the two comes first wins, and the other is ignored.
			key = "proxy"
		}
		if s.seen[key] {
			continue
		}
		s.seen[key] = true
		switch d.key {
		case "hostname":
			s.hostName = d.args[0]
		case "user":
			s.user = d.args[0]
		case "port":
			s.port = d.args[0]
		case "identitiesonly":
			s.identitiesOnly = strings.EqualFold(d.args[0], "yes")
		case "proxyjump":
			s.proxyJump = d.args[0]
		case "proxycommand":
			s.proxyCommand = !strings.EqualFold(d.args[0], "none")
		}
	}
}

// names returns every host named on a Host line, in order. A pattern with a
// wildcard is a rule, not a server, and is left out.
func (c *config) names() []named {
	var out []named
	seen := map[string]bool{}
	var visit func(f *configFile, depth int)
	visited := map[*configFile]bool{}
	visit = func(f *configFile, depth int) {
		if f == nil || visited[f] || depth > maxIncludeDepth {
			return
		}
		visited[f] = true
		for _, d := range f.lines {
			switch d.key {
			case "host":
				for _, p := range d.args {
					if p == "" || strings.HasPrefix(p, "!") || isWildcard(p) || seen[p] {
						continue
					}
					if len(p) > maxName {
						if !c.longNames {
							c.longNames = true
							c.r.AddProblem(f.path, d.line, "a host name longer than 255 characters is skipped")
						}
						continue
					}
					seen[p] = true
					out = append(out, named{name: p, path: f.path, line: d.line})
				}
			case "include":
				for _, sub := range d.subs {
					visit(sub, depth+1)
				}
			}
		}
	}
	visit(c.root, 0)
	return out
}

type named struct {
	name     string
	path     string
	line     int
	fromJump bool
	// before holds, for a host known only as a hop in a ProxyJump list, the
	// hops that come before it. It is reached only through them.
	before []string
}

// patternBlock is a Host line made only of wildcard patterns, other than a
// lone "*", together with the keys set directly under it.
type patternBlock struct {
	pattern    string
	path       string
	line       int
	identities []identity
}

func (c *config) patternBlocks() []patternBlock {
	var out []patternBlock
	files := make([]*configFile, 0, len(c.files))
	for _, f := range c.files {
		files = append(files, f)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	for _, f := range files {
		inBlock := false
		for _, d := range f.lines {
			switch d.key {
			case "host":
				inBlock = false
				// Every pattern is a wildcard or a negation, and at least
				// one is not a negation: a line of negations matches nothing.
				wild, positive := len(d.args) > 0, false
				for _, p := range d.args {
					switch {
					case strings.HasPrefix(p, "!"):
					case isWildcard(p):
						positive = true
					default:
						wild = false
					}
				}
				if !wild || !positive || len(d.args) == 1 && d.args[0] == "*" {
					continue
				}
				out = append(out, patternBlock{pattern: strings.Join(d.args, " "), path: f.path, line: d.line})
				inBlock = true
			case "match":
				inBlock = false
			case "identityfile":
				if inBlock && len(d.args) > 0 {
					last := &out[len(out)-1]
					last.identities = append(last.identities, identity{raw: d.args[0], path: f.path, line: d.line})
				}
			}
		}
	}
	return out
}

// expandHostName resolves the tokens allowed in HostName.
func expandHostName(value, alias string) string {
	if value == "" {
		return alias
	}
	value = strings.ReplaceAll(value, "%%", "\x00")
	value = strings.ReplaceAll(value, "%h", alias)
	return strings.ReplaceAll(value, "\x00", "%")
}

// expandPath resolves ~ and the tokens %d, %h, %r and %u in an IdentityFile
// path. Anything else is left unresolved, and the second result says why.
func (c *config) expandPath(raw, hostName, user string) (string, string) {
	path := raw
	switch {
	case path == "~":
		path = c.home
	case strings.HasPrefix(path, "~/"):
		path = filepath.Join(c.home, path[2:])
	case strings.HasPrefix(path, "~"):
		return "", "names another user's home directory"
	}
	if strings.Contains(path, "${") {
		return "", "uses an environment variable, which isn't resolved"
	}
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] != '%' || i+1 == len(path) {
			b.WriteByte(path[i])
			continue
		}
		i++
		switch path[i] {
		case '%':
			b.WriteByte('%')
		case 'd':
			b.WriteString(c.home)
		case 'h':
			b.WriteString(hostName)
		case 'r':
			if user == "" {
				return "", "uses %r, and the config names no user"
			}
			b.WriteString(user)
		case 'u':
			local := c.r.Home().Env["USER"]
			if local == "" {
				return "", "uses %u, and the local user name isn't known"
			}
			b.WriteString(local)
		default:
			return "", "uses a token that isn't resolved"
		}
	}
	path = b.String()
	if !filepath.IsAbs(path) {
		return "", "is a relative path, which depends on where ssh is run"
	}
	return filepath.Clean(path), ""
}

// jumpHosts splits a ProxyJump value into host names, first hop first.
func jumpHosts(value string) []string {
	if value == "" || strings.EqualFold(value, "none") {
		return nil
	}
	var out []string
	for _, hop := range strings.Split(value, ",") {
		hop = strings.TrimSpace(hop)
		hop = strings.TrimPrefix(hop, "ssh://")
		if at := strings.LastIndexByte(hop, '@'); at >= 0 {
			hop = hop[at+1:]
		}
		if strings.HasPrefix(hop, "[") {
			if end := strings.IndexByte(hop, ']'); end > 0 {
				hop = hop[1:end]
			}
		} else if colon := strings.LastIndexByte(hop, ':'); colon >= 0 && strings.Count(hop, ":") == 1 {
			hop = hop[:colon]
		}
		if hop != "" {
			out = append(out, hop)
		}
	}
	return out
}
