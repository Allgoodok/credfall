// Package ssh finds SSH credentials and the hosts that local settings say
// they open.
package ssh

import (
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/Allgoodok/credfall/internal/keyfile"
	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/secret"
)

// KeyState says what an IdentityFile setting points to.
type KeyState int

const (
	// Here means a private key that is on this laptop.
	Here KeyState = iota
	// HeldElsewhere means the file is a public key. This is normal when a
	// password manager or ssh-agent holds the private half.
	HeldElsewhere
	// Hardware means the file is a handle for a hardware key.
	Hardware
)

// KeyUse is one key that a host is set up to use.
type KeyUse struct {
	// File is the path of the key file. For a key that is Here, it is one of
	// the locations of a credential in Result.Keys.
	File  string
	State KeyState
	// Guessed is true when the config names no key and ssh would try this
	// one because of its default name.
	Guessed bool
	// Path and Line say which config line names the key. They are empty for
	// a guessed key.
	Path string
	Line int
}

// Host is a server named in the SSH config, or a pattern of servers.
type Host struct {
	// Alias is the name on the Host line.
	Alias    string
	HostName string
	User     string
	Port     string
	Path     string
	Line     int
	Keys     []KeyUse
	// Jumps are the hosts in ProxyJump, first hop first. To reach this
	// host, each of them must be passed through.
	Jumps []string
	// Via holds, for each entry of Jumps, the index of that jump host in
	// Result.Hosts, or -1 if it was not read. Names can't be used to look a
	// jump host up: two names that are hidden look the same.
	Via []int
	// GitHub is true when the host is GitHub. It then stands for a GitHub
	// identity with unknown reach, not for a server.
	GitHub bool
	// Pattern is true when Alias is a wildcard pattern and not one server.
	Pattern bool
	// Local is true when the name means something only from where the
	// connection is made: a private address, or a name with no domain.
	Local bool
	// WayUnknown is true when the way to the host could not be followed: a
	// ProxyCommand, a ProxyJump that couldn't be worked out, or one with too
	// many hops. The host may not be reachable directly.
	WayUnknown bool
	// FromJump is true when the host is not named on a Host line and is
	// known only because another host jumps through it.
	FromJump bool
	// Everywhere is true for the entry that stands for "Host *" and
	// "Match all": its keys are offered to every host ssh connects to. It
	// is not a server.
	Everywhere bool
}

// Result is what the SSH finder found.
type Result struct {
	Keys  keyfile.Result
	Hosts []Host
	// InSkippedMatch are keys named only inside Match blocks that were not
	// read. What they open is not known.
	InSkippedMatch []KeyUse
	// Subfolders are the folders inside ~/.ssh. Files in them are read only
	// if the config names them.
	Subfolders []string
}

// defaultKeys are the file names ssh tries when the config names no key.
var defaultKeys = []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk", "id_dsa"}

type finder struct {
	r      *scan.Reader
	sshDir string
	files  []keyfile.File
	byReal map[string]int
	byPath map[string]int
	cfg    *config
}

func (f *finder) addFile(file scan.File) int {
	f.files = append(f.files, keyfile.File{Path: file.Path, Mode: file.Mode, Blocks: keyfile.Parse(file.Data)})
	i := len(f.files) - 1
	f.byReal[file.Real] = i
	f.byPath[file.Path] = i
	return i
}

// read reads a file that may hold key material and returns its index in
// f.files, or -1 if it couldn't be read.
func (f *finder) read(path string) int {
	if i, ok := f.byPath[path]; ok {
		return i
	}
	file, status := f.r.Read(path)
	switch status {
	case scan.OK:
		return f.addFile(file)
	case scan.Duplicate:
		if i, ok := f.byReal[file.Real]; ok {
			f.files[i].Aliases = append(f.files[i].Aliases, path)
			f.byPath[path] = i
			return i
		}
	}
	return -1
}

// classify says what a key file holds, for a host that uses it.
func (f *finder) classify(i int) (KeyState, bool) {
	var public, hardware bool
	for _, b := range f.files[i].Blocks {
		switch {
		case b.Class.IsFinding():
			return Here, true
		case b.Class == keyfile.HardwareHandle:
			hardware = true
		case b.Class == keyfile.Public || b.Class == keyfile.SSHCertificate:
			public = true
		}
	}
	switch {
	case hardware:
		return Hardware, true
	case public:
		return HeldElsewhere, true
	}
	return 0, false
}

// Find reads ~/.ssh: every file in it, the config and the files the config
// includes or names.
//
// The bytes of each file are dropped as soon as it has been classified.
func Find(r *scan.Reader) Result {
	home := r.Home().Dir
	f := &finder{r: r, sshDir: filepath.Join(home, ".ssh"), byReal: map[string]int{}, byPath: map[string]int{}}

	// The config first, so that its bytes are in hand when it is parsed.
	// Every config file is also searched for key material, like any other.
	f.cfg = &config{r: r, home: home, sshDir: f.sshDir, files: map[string]*configFile{}, byPath: map[string]*configFile{}, globbed: map[string][]string{}}
	f.cfg.onRead = func(file scan.File) { f.addFile(file) }
	configPath := filepath.Join(f.sshDir, "config")
	if r.Exists(configPath) {
		f.cfg.root = f.cfg.load(configPath, 0)
	}

	for _, name := range r.List(f.sshDir) {
		f.read(filepath.Join(f.sshDir, name))
	}

	var res Result
	res.Subfolders = r.Subdirs(f.sshDir)

	seen := map[string]bool{}
	// index says where each name is in res.Hosts. jumpsOf holds the jump
	// hosts of each, as written.
	index := map[string]int{}
	var jumpsOf [][]string
	var queue []named
	if f.cfg.root != nil {
		queue = f.cfg.names()
	}
	// The keys under "Host *" and "Match all" are the same for every host.
	// They are worked out for a name that no other Host line can match.
	everywhere := Host{Alias: "*", Pattern: true, Everywhere: true}
	if f.cfg.root != nil {
		f.addKeys(&everywhere, f.cfg.eval("\x00").everywhere)
	}
	for i := 0; i < len(queue); i++ {
		if len(res.Hosts) == maxHosts {
			r.AddProblem(configPath, 0, "more than 2,000 hosts are named; the rest were not read")
			break
		}
		n := queue[i]
		if seen[n.name] {
			continue
		}
		seen[n.name] = true
		host, jumps := f.host(n)
		if f.cfg.exhausted {
			// Cut off part way through: what was read for it can't be trusted.
			break
		}
		res.Hosts = append(res.Hosts, host)
		index[n.name] = len(res.Hosts) - 1
		jumpsOf = append(jumpsOf, jumps)
		// A jump host that no Host line names is still a host to reach.
		for k, j := range jumps {
			if !seen[j] && len(j) <= maxName {
				queue = append(queue, named{name: j, path: n.path, line: n.line, fromJump: true, before: jumps[:k]})
			}
		}
	}
	for i, jumps := range jumpsOf {
		for _, j := range jumps {
			at, ok := index[j]
			if !ok {
				at = -1
			}
			res.Hosts[i].Via = append(res.Hosts[i].Via, at)
		}
	}
	for _, p := range f.cfg.patternBlocks() {
		host := Host{Alias: secret.Name(p.pattern), Pattern: true, Path: p.path, Line: p.line}
		f.addKeys(&host, p.identities)
		if len(host.Keys) > 0 {
			res.Hosts = append(res.Hosts, host)
		}
	}
	if len(everywhere.Keys) > 0 {
		everywhere.Path, everywhere.Line = everywhere.Keys[0].Path, everywhere.Keys[0].Line
		res.Hosts = append(res.Hosts, everywhere)
	}
	for _, id := range f.cfg.skipped {
		var holder Host
		f.addKeys(&holder, []identity{id})
		res.InSkippedMatch = append(res.InSkippedMatch, holder.Keys...)
	}

	res.Keys = keyfile.Pair(f.files)
	f.linkPublicHalves(&res)
	return res
}

// addKeys resolves IdentityFile settings that stand under a pattern, where
// no single host name or user is known.
func (f *finder) addKeys(h *Host, ids []identity) {
	for _, id := range ids {
		if strings.EqualFold(id.raw, "none") {
			continue
		}
		plain := strings.ReplaceAll(id.raw, "%%", "")
		if strings.Contains(plain, "%h") || strings.Contains(plain, "%r") {
			// The path differs for each host the pattern matches. The key
			// is still linked to every named host that the pattern covers.
			continue
		}
		if use, ok := f.identity(id, "", ""); ok {
			addKey(h, use)
		}
	}
}

// addKey adds a key to a host once.
func addKey(h *Host, use KeyUse) {
	for _, have := range h.Keys {
		if have.File == use.File {
			return
		}
	}
	h.Keys = append(h.Keys, use)
}

// linkPublicHalves looks again at every IdentityFile that names a public
// key. If the private half is in a file here after all, the host is linked
// to that file: the config says which key the host takes, and the laptop
// holds it.
func (f *finder) linkPublicHalves(res *Result) {
	private := map[string]string{} // fingerprint -> first file
	for _, c := range res.Keys.Credentials {
		if c.Fingerprint != "" && len(c.Locations) > 0 {
			if _, ok := private[c.Fingerprint]; !ok {
				private[c.Fingerprint] = c.Locations[0].Path
			}
		}
	}
	relink := func(uses []KeyUse) {
		for i := range uses {
			if uses[i].State != HeldElsewhere {
				continue
			}
			idx, ok := f.byPath[uses[i].File]
			if !ok {
				continue
			}
			for _, b := range f.files[idx].Blocks {
				if file, ok := private[b.Fingerprint]; ok && b.Fingerprint != "" && b.Class.IsPublic() {
					uses[i].File, uses[i].State = file, Here
					break
				}
			}
		}
	}
	for i := range res.Hosts {
		relink(res.Hosts[i].Keys)
	}
	relink(res.InSkippedMatch)
}

func isGitHubHost(name string) bool {
	name = strings.ToLower(name)
	return name == "github.com" || strings.HasSuffix(name, ".github.com")
}

func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// host works out one host. The second result is its jump hosts as written,
// for looking them up in the config. Every name in the first result has been
// checked: one shaped like a secret is not kept.
func (f *finder) host(n named) (Host, []string) {
	s := f.cfg.eval(n.name)
	hostName := expandHostName(s.hostName, n.name)
	h := Host{
		Alias:    secret.Name(n.name),
		HostName: secret.Name(hostName),
		User:     secret.Name(s.user),
		Path:     n.path,
		Line:     n.line,
		FromJump: n.fromJump,
		GitHub:   isGitHubHost(hostName),
		Local:    localName(hostName),
	}
	if isPort(s.port) {
		h.Port = s.port
	}
	var jumps []string
	add := func(j string) {
		for _, have := range jumps {
			if have == j {
				return
			}
		}
		// A default such as "Host *" can name a host as its own jump.
		if j == n.name {
			return
		}
		if len(jumps) == maxJumps {
			if !h.WayUnknown {
				f.r.AddProblem(n.path, n.line, "ProxyJump names more than 16 hosts; only the first 16 are followed")
			}
			h.WayUnknown = true
			return
		}
		jumps = append(jumps, j)
		h.Jumps = append(h.Jumps, secret.Name(j))
	}
	// A host known only as a hop in a ProxyJump list is reached through
	// the hops before it. ssh passes them to the hop on its command line,
	// where they win over any ProxyJump the config sets for it.
	for _, j := range n.before {
		add(j)
	}
	own := jumpHosts(s.proxyJump)
	if len(n.before) > 0 {
		own = nil
	}
	for _, j := range own {
		j = strings.ReplaceAll(j, "%%", "\x00")
		j = strings.ReplaceAll(strings.ReplaceAll(j, "%h", hostName), "%n", n.name)
		if strings.Contains(j, "%") {
			f.r.AddProblem(n.path, n.line, "ProxyJump uses a token that isn't resolved")
			h.WayUnknown = true
			continue
		}
		add(strings.ReplaceAll(j, "\x00", "%"))
	}
	if s.proxyCommand && len(n.before) == 0 {
		f.r.AddProblem(n.path, n.line, "this host is reached through a ProxyCommand, which is never run")
		h.WayUnknown = true
	}

	for _, id := range s.identities {
		if strings.EqualFold(id.raw, "none") {
			continue
		}
		if use, ok := f.identity(id, hostName, s.user); ok {
			addKey(&h, use)
		}
	}
	if len(s.identities) == 0 {
		// With no IdentityFile, ssh tries its default key names. Only keys
		// that exist are linked, and only as a guess.
		for _, name := range defaultKeys {
			path := filepath.Join(f.sshDir, name)
			i, ok := f.byPath[path]
			if !ok {
				continue
			}
			if state, ok := f.classify(i); ok && state != HeldElsewhere {
				addKey(&h, KeyUse{File: f.files[i].Path, State: state, Guessed: true})
			}
		}
	}
	return h, jumps
}

// identity resolves one IdentityFile setting.
func (f *finder) identity(id identity, hostName, user string) (KeyUse, bool) {
	path, problem := f.cfg.expandPath(id.raw, hostName, user)
	if problem != "" {
		f.r.AddProblem(id.path, id.line, "IdentityFile "+problem)
		return KeyUse{}, false
	}
	if !f.r.Allowed(path) {
		f.r.AddProblem(id.path, id.line, "IdentityFile points outside the directory given with --home; not read")
		return KeyUse{}, false
	}
	if !f.r.Exists(path) {
		// ssh falls back to the public half when the private file is gone.
		// A setting that names a file that isn't there holds nothing.
		if !f.r.Exists(path + ".pub") {
			return KeyUse{}, false
		}
		path += ".pub"
	}
	i := f.read(path)
	if i < 0 {
		// The reader has already recorded why.
		return KeyUse{}, false
	}
	state, ok := f.classify(i)
	if !ok {
		f.r.AddProblem(id.path, id.line, "IdentityFile names a file that holds no key")
		return KeyUse{}, false
	}
	return KeyUse{File: f.files[i].Path, State: state, Path: id.path, Line: id.line}, true
}

// localName reports whether a host name means something only from where the
// connection is made: a private or local address, or a name with no domain.
// Two bastions can each have a "10.0.0.5" or a "db" behind them.
func localName(name string) bool {
	name = strings.ToLower(name)
	if addr, err := netip.ParseAddr(name); err == nil {
		return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified()
	}
	if !strings.Contains(name, ".") || name == "localhost" {
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}
