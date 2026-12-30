package ssh

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/secret"
	"github.com/Allgoodok/credfall/internal/testhome"
)

func findEnv(t *testing.T, h *testhome.Home, env map[string]string) (Result, []scan.Problem) {
	t.Helper()
	r := scan.NewReader(scan.Home{Dir: h.Dir, Env: env, Confined: true})
	res := Find(r)
	return res, r.Problems()
}

func find(t *testing.T, h *testhome.Home) (Result, []scan.Problem) {
	t.Helper()
	return findEnv(t, h, map[string]string{})
}

// keys writes an unlocked private key under each name in ~/.ssh.
func keys(t *testing.T, h *testhome.Home, names ...string) {
	t.Helper()
	for _, name := range names {
		h.Write(".ssh/"+name, testhome.Ed25519(t).OpenSSH(t))
	}
}

// describe gives one line per host:
//
//	alias=hostname user@port [key …] <jump …> flags
//
// A key is shown by its file name, with "?" if guessed, "(pub)" if only the
// public half is here and "(hw)" for a hardware key.
func describe(h *testhome.Home, res Result) string {
	var out []string
	for _, host := range res.Hosts {
		s := host.Alias
		if host.HostName != host.Alias && !host.Pattern {
			s += "=" + host.HostName
		}
		if host.User != "" || host.Port != "" {
			s += " " + host.User + "@" + host.Port
		}
		var ks []string
		for _, k := range host.Keys {
			name := strings.TrimPrefix(k.File, h.Dir+"/")
			name = strings.TrimPrefix(name, ".ssh/")
			switch k.State {
			case HeldElsewhere:
				name += "(pub)"
			case Hardware:
				name += "(hw)"
			}
			if k.Guessed {
				name += "?"
			}
			ks = append(ks, name)
		}
		s += " [" + strings.Join(ks, " ") + "]"
		if len(host.Jumps) > 0 {
			s += " <" + strings.Join(host.Jumps, " ") + ">"
		}
		if host.GitHub {
			s += " github"
		}
		if host.Pattern {
			s += " pattern"
		}
		if host.FromJump {
			s += " from-jump"
		}
		if host.Everywhere {
			s += " everywhere"
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func check(t *testing.T, h *testhome.Home, res Result, want ...string) {
	t.Helper()
	if got := describe(h, res); got != strings.Join(want, "\n") {
		t.Errorf("hosts:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}

func reasons(problems []scan.Problem) string {
	var out []string
	for _, p := range problems {
		out = append(out, fmt.Sprintf("%d: %s", p.Line, p.Reason))
	}
	return strings.Join(out, "\n")
}

// The first value found wins, not the last. IdentityFile collects.
func TestFirstValueWins(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "one", "two", "three")
	h.Write(".ssh/config", []byte(`# a comment
Host web
  HostName first.example.com
  User alice
  Port 2200
  IdentityFile ~/.ssh/one

host web
  hostname=second.example.com
  USER = bob
  IdentityFile "~/.ssh/two"   # a quoted path

Host *
  User carol
  Port 22
  IdentityFile ~/.ssh/three
  IdentityFile none
`))
	res, problems := find(t, h)
	// "Host *" is a default, not a server. Its key is offered to every
	// host, which the last entry records.
	check(t, h, res, "web=first.example.com alice@2200 [one two three]", "* [three] pattern everywhere")
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
	if k := res.Hosts[0].Keys[1]; k.Line != 11 || k.Guessed {
		t.Errorf("second key: %+v", k)
	}
}

// Host accepts *, ? and negation with !.
func TestPatternsAndNegation(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "prod", "short", "id_ed25519")
	h.Write(".ssh/config", []byte(`Host *.prod.example.com !bastion.prod.example.com
  User deploy
  IdentityFile ~/.ssh/prod

Host bastion.prod.example.com db.prod.example.com
  User ops

Host d?.example.com
  IdentityFile ~/.ssh/short

Host d1.example.com dd1.example.com !ignored
`))
	res, _ := find(t, h)
	check(t, h, res,
		// Ruled out by the negation: only the default key, as a guess.
		"bastion.prod.example.com ops@ [id_ed25519?]",
		// The pattern block comes first, so its user wins.
		"db.prod.example.com deploy@ [prod]",
		"d1.example.com [short]",
		"dd1.example.com [id_ed25519?]",
		// A pattern is not one server. It is listed with the key it names.
		"*.prod.example.com !bastion.prod.example.com [prod] pattern",
		"d?.example.com [short] pattern",
	)

	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"*", "anything", true}, {"*", "", true}, {"a*", "abc", true}, {"a*c", "abc", true}, {"a*c", "abd", false},
		{"?", "a", true}, {"?", "", false}, {"?", "ab", false}, {"*.example.com", "x.example.com", true},
		{"*.example.com", "example.com", false}, {"A.Example.COM", "a.example.com", false}, {"a**b", "ab", true},
		{"*a*b*c*", "xxaxxbxxcxx", true}, {"*a*b*c*", "xxaxxcxxbxx", false}, {"", "", true}, {"", "a", false},
	} {
		if got := matchPattern(c.pattern, c.name); got != c.want {
			t.Errorf("matchPattern(%q, %q) = %v", c.pattern, c.name, got)
		}
	}
}

// Include: paths inside ~/.ssh, wildcards, a block that includes, a loop, and
// more than five levels.
func TestInclude(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "a", "b", "c", "deep")
	h.Write(".ssh/config", []byte(`Include conf.d/*.conf ~/.ssh/missing-file
Include loop-a

Host scoped
  Include scoped.conf

Host last
  IdentityFile ~/.ssh/c
`))
	h.Write(".ssh/conf.d/10-first.conf", []byte("Host one\n  IdentityFile ~/.ssh/a\n"))
	h.Write(".ssh/conf.d/20-second.conf", []byte("Host two\n  IdentityFile ~/.ssh/b\n"))
	h.Write(".ssh/conf.d/ignored.txt", []byte("Host never\n  IdentityFile ~/.ssh/a\n"))
	// A loop between two files.
	h.Write(".ssh/loop-a", []byte("Host in-loop\n  User looper\nInclude loop-b\n"))
	h.Write(".ssh/loop-b", []byte("Include loop-a\nInclude loop-b\n"))
	// Settings in a file included under a Host line apply only to that host.
	h.Write(".ssh/scoped.conf", []byte("User scoped-user\nIdentityFile ~/.ssh/b\n"))

	res, problems := find(t, h)
	check(t, h, res,
		"one [a]",
		"two [b]",
		"in-loop looper@ []",
		"scoped scoped-user@ [b]",
		"last [c]",
	)
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}

	// Six files, each including the next: the sixth level is not followed.
	deep := testhome.New(t)
	keys(t, deep, "deep")
	deep.Write(".ssh/config", []byte("Include level-1\n"))
	for i := 1; i <= 6; i++ {
		deep.Write(fmt.Sprintf(".ssh/level-%d", i), []byte(fmt.Sprintf("Include level-%d\nHost host-%d\n  IdentityFile ~/.ssh/deep\n", i+1, i)))
	}
	res, problems = find(t, deep)
	// An included file's hosts come where its Include line is.
	check(t, deep, res, "host-5 [deep]", "host-4 [deep]", "host-3 [deep]", "host-2 [deep]", "host-1 [deep]")
	if got := reasons(problems); got != "1: Include goes more than 5 levels deep; not followed" {
		t.Errorf("problems: %s", got)
	}
}

// A config built to repeat itself can't stall the scan.
func TestIncludeBombIsStopped(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "id_ed25519")
	many := strings.Repeat("Include next\n", 400)
	h.Write(".ssh/config", []byte("Host target\n  User me\n"+strings.Replace(many, "next", "f1", -1)))
	for i := 1; i <= 5; i++ {
		h.Write(fmt.Sprintf(".ssh/f%d", i), []byte(strings.Replace(many, "next", fmt.Sprintf("f%d", i+1), -1)))
	}
	res, problems := find(t, h)
	check(t, h, res, "target me@ [id_ed25519?]")
	if !strings.Contains(reasons(problems), "too many times") {
		t.Errorf("problems: %s", reasons(problems))
	}
}

// ProxyJump through two hosts, in each of the forms ssh accepts.
func TestProxyJump(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "k")
	h.Write(".ssh/config", []byte(`Host inner
  HostName inner.internal.example.com
  ProxyJump edge,middle
  IdentityFile ~/.ssh/k

Host edge
  HostName edge.example.com
  IdentityFile ~/.ssh/k

Host middle
  HostName middle.internal.example.com
  ProxyJump edge
  IdentityFile ~/.ssh/k

Host forms
  ProxyJump ops@unnamed.example.com:2222,ssh://root@[2001:db8::1]:22
  IdentityFile ~/.ssh/k

Host direct
  ProxyJump none
  IdentityFile ~/.ssh/k

Host *
  ProxyJump edge
`))
	res, problems := find(t, h)
	check(t, h, res,
		"inner=inner.internal.example.com [k] <edge middle>",
		// "Host *" says to jump through edge, which edge itself can't do.
		"edge=edge.example.com [k]",
		"middle=middle.internal.example.com [k] <edge>",
		"forms [k] <unnamed.example.com 2001:db8::1>",
		"direct [k]",
		// Hosts known only because another host jumps through them.
		"unnamed.example.com [] <edge> from-jump",
		"2001:db8::1 [] <unnamed.example.com> from-jump",
	)
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
}

// ~, %d, %h, %r and %u are resolved in paths. Anything else is left
// unresolved and listed.
func TestPathTokens(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "key_box.example.com", "admin_key", "me_key", "plain", "percent%")
	config := `Host box
  HostName box.example.com
  User admin
  IdentityFile %d/.ssh/key_%h
  IdentityFile ~/.ssh/%r_key
  IdentityFile ~/.ssh/%u_key
  IdentityFile ~/.ssh/%C
  IdentityFile ${HOME}/.ssh/plain
  IdentityFile relative/plain
  IdentityFile ~someone/.ssh/plain
  IdentityFile ~/.ssh/percent%%
  IdentityFile ` + h.Path(".ssh/plain") + `

Host no-user
  IdentityFile ~/.ssh/%r_key
`
	h.Write(".ssh/config", []byte(config))

	res, problems := find(t, h)
	check(t, h, res, "box=box.example.com admin@ [key_box.example.com admin_key percent% plain]", "no-user []")
	want := strings.Join([]string{
		"6: IdentityFile uses %u, and the local user name isn't known",
		"7: IdentityFile uses a token that isn't resolved",
		"8: IdentityFile uses an environment variable, which isn't resolved",
		"9: IdentityFile is a relative path, which depends on where ssh is run",
		"10: IdentityFile names another user's home directory",
		"15: IdentityFile uses %r, and the config names no user",
	}, "\n")
	if got := reasons(problems); got != want {
		t.Errorf("problems:\n%s\nwant:\n%s", got, want)
	}

	// With the local user name known, %u resolves.
	res, _ = findEnv(t, h, map[string]string{"USER": "me"})
	check(t, h, res, "box=box.example.com admin@ [key_box.example.com admin_key me_key percent% plain]", "no-user []")
}

// "Match exec" is never run. Match blocks are skipped, except "Match all".
func TestMatchBlocks(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "k", "from-match", "from-match-all")
	marker := h.Path("it-ran")
	h.Write(".ssh/config", []byte(fmt.Sprintf(`Host target
  HostName target.example.com

Match host target exec "touch %s"
  User from-exec
  IdentityFile ~/.ssh/from-match

Match user root
  User from-match
  IdentityFile ~/.ssh/from-match

Match all
  User from-match-all
  IdentityFile ~/.ssh/from-match-all

Host target
  ProxyCommand sh -c "touch %s"
`, marker, marker)))

	res, problems := find(t, h)
	if _, err := os.Lstat(marker); err == nil {
		t.Fatal("a command from the config was run")
	}
	check(t, h, res, "target=target.example.com from-match-all@ [from-match-all]", "* [from-match-all] pattern everywhere")
	// A key named only in a skipped block is remembered, so that the output
	// doesn't claim that nothing names it.
	if len(res.InSkippedMatch) != 2 || !strings.HasSuffix(res.InSkippedMatch[0].File, "/from-match") || res.InSkippedMatch[0].Line != 6 {
		t.Errorf("keys in skipped Match blocks: %+v", res.InSkippedMatch)
	}
	want := strings.Join([]string{
		`4: "Match exec" is never run`,
		`8: a "Match" block is skipped; only "Match all" is read`,
		"1: this host is reached through a ProxyCommand, which is never run",
	}, "\n")
	if got := reasons(problems); got != want {
		t.Errorf("problems:\n%s\nwant:\n%s", got, want)
	}
}

// github.com as a host is a GitHub identity, not a server.
func TestGitHubHost(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "personal", "work")
	h.Write(".ssh/config", []byte(`Host github.com
  IdentityFile ~/.ssh/personal
Host gh-work
  HostName ssh.github.com
  Port 443
  IdentityFile ~/.ssh/work
Host not-github
  HostName github.com.example.org
  IdentityFile ~/.ssh/work
`))
	res, _ := find(t, h)
	check(t, h, res, "github.com [personal] github", "gh-work=ssh.github.com @443 [work] github", "not-github=github.com.example.org [work]")
}

// A host with no IdentityFile: ssh would try its default keys. Only keys
// with a default name that exist are linked, and only as a guess.
func TestDefaultKeysAreAGuess(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "id_ed25519", "id_rsa", "not-a-default-name")
	hw := testhome.Hardware(t)
	h.Write(".ssh/id_ed25519_sk", hw.Private)
	// A default name that holds a public key opens nothing.
	h.Write(".ssh/id_ecdsa", testhome.ECDSA(t).PublicLine("public, despite the name"))
	h.Write(".ssh/config", []byte("Host bare\n  HostName bare.example.com\nHost named\n  IdentityFile ~/.ssh/not-a-default-name\n"))

	res, _ := find(t, h)
	check(t, h, res, "bare=bare.example.com [id_rsa? id_ed25519? id_ed25519_sk(hw)?]", "named [not-a-default-name]")
	if len(res.Keys.Credentials) != 3 || len(res.Keys.Hardware) != 1 {
		t.Errorf("%d credentials and %d hardware keys, want 3 and 1", len(res.Keys.Credentials), len(res.Keys.Hardware))
	}
}

// IdentityFile that points to a public key is normal when a password manager
// or ssh-agent holds the private half. It is not a credential.
func TestPrivateHalfHeldElsewhere(t *testing.T) {
	h := testhome.New(t)
	h.WriteMode(".ssh/agent-key.pub", testhome.Ed25519(t).PublicLine("in the agent"), 0o644)
	h.WriteMode(".ssh/gone.pub", testhome.Ed25519(t).PublicLine("private file deleted"), 0o644)
	h.Write(".ssh/notes.txt", []byte("no key in here\n"))
	h.Write(".ssh/config", []byte(`Host a
  IdentityFile ~/.ssh/agent-key.pub
Host b
  IdentityFile ~/.ssh/gone
Host c
  IdentityFile ~/.ssh/not-there-at-all
Host d
  IdentityFile ~/.ssh/notes.txt
`))
	res, problems := find(t, h)
	check(t, h, res, "a [agent-key.pub(pub)]", "b [gone.pub(pub)]", "c []", "d []")
	if len(res.Keys.Credentials) != 0 {
		t.Errorf("a public key was reported as a credential")
	}
	if got := reasons(problems); got != "8: IdentityFile names a file that holds no key" {
		t.Errorf("problems: %s", got)
	}
}

// known_hosts proves this laptop contacted a server. It doesn't prove which
// key opens it, so it never links a key to a host.
func TestKnownHostsIsNeverAnEdge(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "id_ed25519")
	h.WriteMode(".ssh/known_hosts", append(testhome.KnownHostsLine("bastion.example.com", testhome.Ed25519(t)), testhome.KnownHostsLine("db.example.com", testhome.RSA(t))...), 0o644)
	res, _ := find(t, h)
	if len(res.Hosts) != 0 {
		t.Errorf("hosts were made from known_hosts: %s", describe(h, res))
	}
	if res.Keys.KnownHosts != 2 || len(res.Keys.Credentials) != 1 {
		t.Errorf("known_hosts entries %d, credentials %d", res.Keys.KnownHosts, len(res.Keys.Credentials))
	}
}

// A key the config names is read wherever it is in the home directory, and
// nothing outside the directory given with --home is touched.
func TestKeysOutsideTheSSHFolder(t *testing.T) {
	outside := testhome.New(t)
	stray := outside.Write("stray-key", testhome.Ed25519(t).OpenSSH(t))
	outside.Write("conf/extra", []byte("Host leaked\n  User leaked\n"))

	h := testhome.New(t)
	k := testhome.Ed25519(t)
	h.Write("work/keys/prod.pem", k.OpenSSH(t))
	h.Symlink(h.Path("work/keys/prod.pem"), ".ssh/prod-link")
	h.Write(".ssh/config", []byte(fmt.Sprintf(`Include %s/conf/*
Host prod
  IdentityFile ~/work/keys/prod.pem
Host prod-again
  IdentityFile ~/.ssh/prod-link
Host stray
  IdentityFile %s
`, outside.Dir, stray)))

	res, problems := find(t, h)
	// One file reached by two paths is one key. It is named by the path
	// that was read first.
	check(t, h, res, "prod [prod-link]", "prod-again [prod-link]", "stray []")
	if len(res.Keys.Credentials) != 1 || res.Keys.Credentials[0].Fingerprint != k.Fingerprint || len(res.Keys.Credentials[0].Locations) != 2 {
		t.Fatalf("credentials: %+v", res.Keys.Credentials)
	}
	want := "0: an Include points outside the directory given with --home; not followed\n7: IdentityFile points outside the directory given with --home; not read"
	if got := reasons(problems); got != want {
		t.Errorf("problems:\n%s\nwant:\n%s", got, want)
	}
}

// A private key pasted into the config file is still a private key.
func TestKeyInsideTheConfigFile(t *testing.T) {
	h := testhome.New(t)
	k := testhome.Ed25519(t)
	h.Write(".ssh/config", append([]byte("Host a\n  User me\n\n"), k.OpenSSH(t)...))
	res, _ := find(t, h)
	if len(res.Keys.Credentials) != 1 || res.Keys.Credentials[0].Fingerprint != k.Fingerprint {
		t.Errorf("credentials: %+v", res.Keys.Credentials)
	}
}

// No config file at all is not a problem.
func TestNoConfig(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "id_ed25519")
	res, problems := find(t, h)
	if len(res.Hosts) != 0 || len(problems) != 0 || len(res.Keys.Credentials) != 1 {
		t.Errorf("hosts %d, problems %v, credentials %d", len(res.Hosts), problems, len(res.Keys.Credentials))
	}
}

// Too many hosts: the scan stops reading them and says so.
func TestTooManyHosts(t *testing.T) {
	h := testhome.New(t)
	var b strings.Builder
	b.WriteString("Host")
	for i := 0; i < maxHosts+50; i++ {
		fmt.Fprintf(&b, " h%d", i)
	}
	h.Write(".ssh/config", []byte(b.String()+"\n  User me\n"))
	res, problems := find(t, h)
	if len(res.Hosts) != maxHosts || !strings.Contains(reasons(problems), "more than 2,000 hosts") {
		t.Errorf("%d hosts, problems: %s", len(res.Hosts), reasons(problems))
	}
}

// The worst config that fits in the size limits still finishes quickly.
func TestHostileConfigFinishesQuickly(t *testing.T) {
	h := testhome.New(t)
	var b strings.Builder
	// Many hosts with long names, and many patterns built to be slow to match.
	name := strings.Repeat("a", 200)
	b.WriteString("Host")
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&b, " %s%d", name, i)
	}
	b.WriteString("\n")
	pattern := strings.Repeat("*a", 40) + "b"
	for i := 0; i < 5000; i++ {
		b.WriteString("Host " + pattern + "\n")
	}
	for i := 0; i < 3000; i++ {
		b.WriteString("Include conf.d/*\n")
	}
	if b.Len() > scan.MaxFileSize {
		t.Fatalf("the test config is %d bytes, over the limit", b.Len())
	}
	h.Write(".ssh/config", []byte(b.String()))
	h.Write(".ssh/conf.d/one", []byte("Host x\n  User y\n"))

	start := time.Now()
	_, problems := find(t, h)
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("the scan took %s", took)
	} else {
		t.Logf("the scan took %s", took)
	}
	if !strings.Contains(reasons(problems), "too large to work out in full") {
		t.Errorf("problems: %s", reasons(problems))
	}
}

// ssh compares host names as written: "Host DB" and "Host db" are two hosts.
func TestHostNamesAreCaseSensitive(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "upper", "lower")
	h.Write(".ssh/config", []byte("Host DB\n  HostName upper.example.com\n  IdentityFile ~/.ssh/upper\nHost db\n  HostName lower.example.com\n  IdentityFile ~/.ssh/lower\n"))
	res, _ := find(t, h)
	check(t, h, res, "DB=upper.example.com [upper]", "db=lower.example.com [lower]")
}

// Quotes and backslashes in arguments, as ssh reads them.
func TestQuoting(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "my key", "it's", "plain")
	h.Write(".ssh/config", []byte(strings.Join([]string{
		`Host a`, `  IdentityFile ~/.ssh/my\ key`,
		`Host b`, `  IdentityFile '~/.ssh/my key'`,
		`Host c`, `  IdentityFile ~/.ssh/"my key"`,
		`Host d`, `  IdentityFile "~/.ssh/it's"`,
		`Host e`, `  IdentityFile ~/.ssh/it\'s # a comment`,
		`Host "f g" h`, `  IdentityFile=~/.ssh/plain`,
	}, "\n")))
	res, problems := find(t, h)
	check(t, h, res, "a [my key]", "b [my key]", "c [my key]", "d [it's]", "e [it's]", "f g [plain]", "h [plain]")
	if len(problems) != 0 {
		t.Errorf("problems: %s", reasons(problems))
	}
	for _, c := range []struct {
		in   string
		want []string
	}{
		{``, nil}, {`  # only a comment`, nil}, {`a b`, []string{"a", "b"}}, {`"a b" c`, []string{"a b", "c"}},
		{`a\ b`, []string{"a b"}}, {`'a "b"'`, []string{`a "b"`}}, {`a"b c"d`, []string{"ab cd"}}, {`"unclosed x`, []string{"unclosed x"}},
		{`a\\b`, []string{`a\b`}}, {`a\nb`, []string{`a\nb`}}, {`""`, []string{""}}, {`a #b`, []string{"a"}}, {`a#b`, []string{"a#b"}},
	} {
		if got := splitArgs(c.in); strings.Join(got, "|") != strings.Join(c.want, "|") || len(got) != len(c.want) {
			t.Errorf("splitArgs(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// ProxyJump and ProxyCommand: whichever comes first wins.
func TestProxyJumpAndProxyCommand(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "k")
	h.Write(".ssh/config", []byte(`Host command-first
  ProxyCommand nc %h %p
  IdentityFile ~/.ssh/k
Host jump-first
  ProxyJump edge
  ProxyCommand nc %h %p
  IdentityFile ~/.ssh/k
Host command-off
  ProxyCommand none
  IdentityFile ~/.ssh/k
Host with-tokens
  HostName real.example.com
  ProxyJump jump-%h,%n-gw,bad-%p
  IdentityFile ~/.ssh/k
Host *
  ProxyJump edge
`))
	res, problems := find(t, h)
	check(t, h, res,
		"command-first [k]",
		"jump-first [k] <edge>",
		"command-off [k]",
		"with-tokens=real.example.com [k] <jump-real.example.com with-tokens-gw>",
		"edge [] from-jump",
		"jump-real.example.com [] <edge> from-jump",
		"with-tokens-gw [] <jump-real.example.com> from-jump",
	)
	want := "1: this host is reached through a ProxyCommand, which is never run\n11: ProxyJump uses a token that isn't resolved"
	if got := reasons(problems); got != want {
		t.Errorf("problems:\n%s\nwant:\n%s", got, want)
	}
}

// Patterns that must not make a link.
func TestPatternsThatLinkNothing(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "id_rsa", "k")
	h.Mkdir(".ssh/box.corp")
	h.Write(".ssh/box.corp/id_rsa", testhome.Ed25519(t).OpenSSH(t))
	h.Write(".ssh/config", []byte(`Host *.corp
  IdentityFile ~/.ssh/%h/id_rsa
Host !alpha !beta
  IdentityFile ~/.ssh/k
Host box.corp
  User me
`))
	res, problems := find(t, h)
	// %h differs for each host the pattern covers, so the pattern itself
	// names no key. A line made only of negations matches nothing.
	check(t, h, res, "box.corp me@ [box.corp/id_rsa]")
	if len(problems) != 0 {
		t.Errorf("problems: %s", reasons(problems))
	}
	if got := strings.Join(res.Subfolders, ","); got != "box.corp" {
		t.Errorf("folders inside ~/.ssh: %s", got)
	}
}

// IdentityFile that names a public key whose private half is in a file here:
// the host is linked to the private key.
func TestPublicKeyNamedButPrivateHalfIsHere(t *testing.T) {
	h := testhome.New(t)
	k := testhome.Ed25519(t)
	h.Write(".ssh/deploy", k.OpenSSH(t))
	h.WriteMode(".ssh/deploy.pub", k.PublicLine("deploy"), 0o644)
	h.WriteMode(".ssh/agent.pub", testhome.Ed25519(t).PublicLine("agent"), 0o644)
	h.Write(".ssh/config", []byte("Host a\n  IdentityFile ~/.ssh/deploy.pub\n  IdentitiesOnly yes\nHost b\n  IdentityFile ~/.ssh/agent.pub\n"))
	res, _ := find(t, h)
	check(t, h, res, "a [deploy]", "b [agent.pub(pub)]")
}

// A config with only "Host *": its key is offered to every host.
func TestOnlyDefaults(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "id_ed25519")
	h.Write(".ssh/config", []byte("Host *\n  IdentityFile ~/.ssh/id_ed25519\n  AddKeysToAgent yes\n"))
	res, _ := find(t, h)
	check(t, h, res, "* [id_ed25519] pattern everywhere")
	if k := res.Hosts[0].Keys[0]; k.Line != 2 || k.Guessed {
		t.Errorf("key: %+v", k)
	}
}

// The same key under a host and under "Host *" is listed once for the host.
func TestSameKeyNamedTwice(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "k")
	h.Write(".ssh/config", []byte("Host a\n  IdentityFile ~/.ssh/k\n  IdentityFile ~/.ssh/%C\nHost b\n  IdentityFile ~/.ssh/%C\nHost *\n  IdentityFile ~/.ssh/k\n"))
	res, problems := find(t, h)
	check(t, h, res, "a [k]", "b [k]", "* [k] pattern everywhere")
	// One line that can't be read is reported once per line, not per host.
	if got := reasons(problems); got != "3: IdentityFile uses a token that isn't resolved\n5: IdentityFile uses a token that isn't resolved" {
		t.Errorf("problems: %s", got)
	}
}

// An Include that reaches outside the home directory through a link lists
// nothing there, and no file name from there is shown.
func TestIncludeThroughALinkedFolder(t *testing.T) {
	outside := testhome.New(t)
	outside.Write("conf/customer-list.txt", []byte("Host leaked\n  User leaked\n"))

	h := testhome.New(t)
	h.Symlink(outside.Path("conf"), ".ssh/shared")
	h.Symlink(outside.Path("conf"), "linked")
	h.Write(".ssh/config", []byte("Include shared/*\nInclude ~/linked/*.txt\nInclude ~/*/customer-list.txt\nHost a\n  User me\n"))
	res, problems := find(t, h)
	check(t, h, res, "a me@ []")
	// One problem for each Include line, naming the pattern as written, and
	// one for the link in ~/.ssh itself. None names a file from outside.
	want := strings.Join([]string{
		h.Path(".ssh/shared/*") + ": an Include points outside the directory given with --home; not followed",
		h.Path("linked/*.txt") + ": an Include points outside the directory given with --home; not followed",
		h.Path("*/customer-list.txt") + ": an Include points outside the directory given with --home; not followed",
		h.Path(".ssh/shared") + ": points outside the directory given with --home; not read",
	}, "\n")
	var got []string
	for _, p := range problems {
		got = append(got, p.Path+": "+p.Reason)
	}
	if strings.Join(got, "\n") != want {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), want)
	}
}

// Names that are shaped like secrets are not kept as names.
func TestNamesShapedLikeSecretsAreHidden(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "k")
	token, hexToken := testhome.GitHubToken(t, "ghp_"), testhome.HexToken(t)
	h.Write(".ssh/config", []byte(strings.Join([]string{
		"Host " + token,
		"  HostName " + hexToken + ".example.com",
		"  User " + token,
		"  Port " + hexToken,
		"  ProxyJump " + token + "@" + hexToken + ".example.com",
		"  IdentityFile ~/.ssh/k",
		"Host *." + hexToken,
		"  IdentityFile ~/.ssh/k",
	}, "\n")))
	res, _ := find(t, h)
	printed := fmt.Sprintf("%+v", res)
	if strings.Contains(printed, token) || strings.Contains(printed, hexToken) {
		t.Fatalf("a value shaped like a secret was kept as a name:\n%s", printed)
	}
	// The host's alias, host name, user and jump; the jump host's alias and
	// host name; and the pattern.
	if n := strings.Count(printed, secret.HiddenName); n != 7 {
		t.Errorf("%d names were hidden, want 7:\n%s", n, printed)
	}
	if res.Hosts[0].Port != "" {
		t.Errorf("a port that isn't a number was kept: %q", res.Hosts[0].Port)
	}
}

// One enormous host name and pattern can't stall the scan.
func TestLongNamesFinishQuickly(t *testing.T) {
	h := testhome.New(t)
	h.Write(".ssh/config", []byte("Host "+strings.Repeat("a", 600000)+" short\nHost "+strings.Repeat("*a", 150000)+"b\n  User me\n"))
	start := time.Now()
	res, problems := find(t, h)
	// Far above what it takes, for the race detector on a busy machine.
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("the scan took %s", took)
	}
	check(t, h, res, "short []")
	if !strings.Contains(reasons(problems), "a host name longer than 255 characters is skipped") {
		t.Errorf("problems: %s", reasons(problems))
	}
}
