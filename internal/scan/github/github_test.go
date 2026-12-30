package github

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/testhome"
)

func find(t *testing.T, h *testhome.Home, env map[string]string) (Result, []scan.Problem) {
	t.Helper()
	if env == nil {
		env = map[string]string{}
	}
	r := scan.NewReader(scan.Home{Dir: h.Dir, Env: env, Confined: true})
	res := Find(r)
	for _, tok := range res.Tokens {
		if !tok.sec.IsZero() {
			t.Errorf("a token's value was kept after the finder returned")
		}
	}
	return res, r.Problems()
}

// describe gives one line per token: kind, host, user, and the line numbers.
func describe(res Result) string {
	var out []string
	for _, tok := range res.Tokens {
		s := fmt.Sprintf("%d %s %s", tok.Kind, tok.Host, tok.User)
		for _, l := range tok.Locations {
			if l.Env != "" {
				s += " $" + l.Env
			} else {
				s += fmt.Sprintf(" :%d", l.Line)
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func check(t *testing.T, res Result, want ...string) {
	t.Helper()
	if got := describe(res); got != strings.Join(want, "\n") {
		t.Errorf("tokens:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}

// ~/.config/gh/hosts.yml: host, user, and the token if the file holds it.
func TestHostsFile(t *testing.T) {
	h := testhome.New(t)
	h.Write(".config/gh/hosts.yml", []byte(fmt.Sprintf(`github.com:
    oauth_token: %s
    user: octo-dev
    git_protocol: ssh
ghe.example.com:
    user: work-user
    users:
        work-user:
            oauth_token: %s
        second-user:
            oauth_token: %s
keychain.example.com:
    user: kc-user
    git_protocol: https
    users:
        kc-user: {}
        other-kc:
filler.example.com:
    user: someone
    oauth_token: <token>
`, testhome.GitHubToken(t, "gho_"), testhome.GitHubToken(t, "ghp_"), testhome.HexToken(t))))

	res, problems := find(t, h, nil)
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
	check(t, res,
		fmt.Sprintf("%d github.com octo-dev :2", OAuth),
		fmt.Sprintf("%d ghe.example.com work-user :9", Classic),
		fmt.Sprintf("%d ghe.example.com second-user :11", OldStyle),
	)
	// A login with no token in the file: held in the keychain, not checked.
	var keychain []string
	for _, k := range res.Keychain {
		keychain = append(keychain, k.Host+" "+k.User)
	}
	if got := strings.Join(keychain, "; "); got != "keychain.example.com kc-user; keychain.example.com other-kc" {
		t.Errorf("keychain logins: %s", got)
	}
	if res.Placeholders != 1 {
		t.Errorf("Placeholders = %d, want 1", res.Placeholders)
	}
}

// GH_CONFIG_DIR and XDG_CONFIG_HOME move the GitHub CLI's files.
func TestConfigDirFromEnvironment(t *testing.T) {
	h := testhome.New(t)
	hosts := func(user string) []byte {
		return []byte("github.com:\n  user: " + user + "\n  oauth_token: " + testhome.GitHubToken(t, "gho_") + "\n")
	}
	h.Write(".config/gh/hosts.yml", hosts("default-place"))
	h.Write("xdg/gh/hosts.yml", hosts("xdg-place"))
	h.Write("custom/hosts.yml", hosts("custom-place"))

	res, _ := find(t, h, map[string]string{"XDG_CONFIG_HOME": h.Path("xdg")})
	check(t, res, fmt.Sprintf("%d github.com xdg-place :3", OAuth))

	res, _ = find(t, h, map[string]string{"XDG_CONFIG_HOME": h.Path("xdg"), "GH_CONFIG_DIR": h.Path("custom")})
	check(t, res, fmt.Sprintf("%d github.com custom-place :3", OAuth))
}

// A hosts.yml that isn't valid YAML is listed, and the library's message,
// which can quote the file, is never used.
func TestBrokenHostsFile(t *testing.T) {
	h := testhome.New(t)
	token := testhome.GitHubToken(t, "ghp_")
	h.Write(".config/gh/hosts.yml", []byte("github.com:\n\toauth_token: "+token+"\n  user: [unclosed\n"))
	res, problems := find(t, h, nil)
	if len(res.Tokens) != 0 || len(problems) != 1 || problems[0].Reason != "isn't valid YAML" {
		t.Errorf("tokens %d, problems %v", len(res.Tokens), problems)
	}

	// Valid YAML of an unexpected shape is not a problem and not a crash.
	for _, doc := range []string{"", "just a string", "- a\n- list\n", "github.com: 12\n", "github.com:\n  users: [a, b]\n", "a: &x\n  oauth_token: *x\n"} {
		h.Write(".config/gh/hosts.yml", []byte(doc))
		if res, _ := find(t, h, nil); len(res.Tokens) != 0 {
			t.Errorf("%q gave %d tokens", doc, len(res.Tokens))
		}
	}
}

// ~/.git-credentials and ~/.config/git/credentials: entries for GitHub hosts.
func TestGitCredentials(t *testing.T) {
	h := testhome.New(t)
	classic := testhome.GitHubToken(t, "ghp_")
	h.Write(".git-credentials", []byte(strings.Join([]string{
		"https://octo-dev:" + classic + "@github.com",
		"# a comment",
		"",
		// The token stored as the user name, a common habit.
		"https://" + testhome.GitHubToken(t, "github_pat_") + ":x-oauth-basic@github.com",
		// An old-style token counts in a GitHub place.
		"https://old-user:" + testhome.HexToken(t) + "@gist.github.com",
		// The same shape for another host is out of scope.
		"https://someone:" + testhome.HexToken(t) + "@gitlab.example.com",
		"https://someone:" + testhome.Alnum(t, 20) + "@bitbucket.example.com",
		// A prefixed token is a GitHub token wherever it is stored.
		"https://bot:" + testhome.GitHubToken(t, "ghs_") + "@git.internal.example.com:8443",
		// A password that isn't a token, for a GitHub host.
		"https://octo-dev:" + testhome.Alnum(t, 14) + "@github.com",
		"https://octo-dev:changeme@github.com",
		"https://github.com",
		"://" + testhome.GitHubToken(t, "ghp_") + " not an address",
	}, "\n")))
	// The same token again in the second file: one credential, two places.
	h.Write(".config/git/credentials", []byte("https://octo-dev:"+classic+"@github.com\n"))

	res, problems := find(t, h, nil)
	check(t, res,
		fmt.Sprintf("%d github.com octo-dev :1 :1", Classic),
		fmt.Sprintf("%d github.com  :4", FineGrained),
		fmt.Sprintf("%d gist.github.com old-user :5", OldStyle),
		fmt.Sprintf("%d git.internal.example.com:8443 bot :8", AppInstallation),
		fmt.Sprintf("%d github.com  :9", Password),
	)
	if res.OtherHosts != 2 || res.Placeholders != 1 {
		t.Errorf("OtherHosts = %d, Placeholders = %d, want 2 and 1", res.OtherHosts, res.Placeholders)
	}
	if len(problems) != 1 || problems[0].Line != 12 || problems[0].Reason != "not a valid stored login" {
		t.Errorf("problems: %v", problems)
	}
	if !strings.HasSuffix(res.Tokens[0].Locations[1].Path, ".config/git/credentials") {
		t.Errorf("second location: %+v", res.Tokens[0].Locations)
	}
}

// ~/.netrc: entries for GitHub hosts.
func TestNetrc(t *testing.T) {
	h := testhome.New(t)
	h.Write(".netrc", []byte(strings.Join([]string{
		"# comment",
		"machine github.com login octo-dev password " + testhome.GitHubToken(t, "ghp_"),
		"machine api.github.com",
		"  login octo-dev",
		`  password "` + testhome.GitHubToken(t, "gho_") + `"`,
		"machine other.example.com login me password " + testhome.Unique(t, 16),
		"machine uploads.github.com login " + testhome.GitHubToken(t, "ghu_") + " password x-oauth-basic",
		"macdef init",
		"  machine github.com login macro password " + testhome.GitHubToken(t, "ghp_"),
		"",
		"default login anonymous password " + testhome.GitHubToken(t, "ghr_"),
		"machine ghcr.io login octo-dev account ignored password " + testhome.HexToken(t),
	}, "\n")))

	res, problems := find(t, h, nil)
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
	check(t, res,
		fmt.Sprintf("%d github.com octo-dev :2", Classic),
		fmt.Sprintf("%d api.github.com octo-dev :3", OAuth),
		fmt.Sprintf("%d uploads.github.com  :7", AppUser),
		// "default" stands for every other host, so its token counts.
		fmt.Sprintf("%d  anonymous :11", Refresh),
		fmt.Sprintf("%d ghcr.io octo-dev :12", OldStyle),
	)
	if res.OtherHosts != 1 {
		t.Errorf("OtherHosts = %d, want 1", res.OtherHosts)
	}
}

// A host the GitHub CLI is logged in to counts as a GitHub host elsewhere.
func TestEnterpriseHostFromHostsFile(t *testing.T) {
	h := testhome.New(t)
	h.Write(".config/gh/hosts.yml", []byte("git.corp.example.com:\n  user: me\n"))
	h.Write(".netrc", []byte("machine git.corp.example.com login me password "+testhome.HexToken(t)+"\nmachine git.other.example.com login me password "+testhome.HexToken(t)+"\n"))
	res, _ := find(t, h, nil)
	check(t, res, fmt.Sprintf("%d git.corp.example.com me :1", OldStyle))
}

// GH_TOKEN and GITHUB_TOKEN.
func TestEnvironment(t *testing.T) {
	h := testhome.New(t)
	token := testhome.GitHubToken(t, "gho_")
	h.Write(".config/gh/hosts.yml", []byte("github.com:\n  user: octo-dev\n  oauth_token: "+token+"\n"))

	res, _ := find(t, h, map[string]string{"GH_TOKEN": token, "GITHUB_TOKEN": testhome.GitHubToken(t, "github_pat_")})
	check(t, res,
		fmt.Sprintf("%d github.com octo-dev :3 $GH_TOKEN", OAuth),
		fmt.Sprintf("%d   $GITHUB_TOKEN", FineGrained),
	)

	res, _ = find(t, testhome.New(t), map[string]string{"GH_TOKEN": testhome.HexToken(t), "GITHUB_TOKEN": "${GITHUB_TOKEN}"})
	check(t, res, fmt.Sprintf("%d   $GH_TOKEN", OldStyle))
	if res.Placeholders != 1 {
		t.Errorf("Placeholders = %d, want 1", res.Placeholders)
	}

	// A value of no known shape still counts here, because the place is
	// GitHub-specific.
	res, _ = find(t, testhome.New(t), map[string]string{"GITHUB_TOKEN": testhome.Alnum(t, 30)})
	check(t, res, fmt.Sprintf("%d   $GITHUB_TOKEN", Unknown))
}

// The kind comes from the prefix. The length is not checked: GitHub began
// rolling out a longer ghs_ format in April 2026.
func TestPrefixTable(t *testing.T) {
	cases := []struct {
		token string
		kind  Kind
	}{
		{testhome.GitHubToken(t, "ghp_"), Classic},
		{testhome.GitHubToken(t, "github_pat_") + "_" + testhome.Alnum(t, 59), FineGrained},
		{testhome.GitHubToken(t, "gho_"), OAuth},
		{testhome.GitHubToken(t, "ghu_"), AppUser},
		{testhome.GitHubToken(t, "ghs_"), AppInstallation},
		{"ghs_" + testhome.Alnum(t, 12) + "." + testhome.Alnum(t, 180) + "-" + testhome.Alnum(t, 40), AppInstallation},
		{testhome.GitHubToken(t, "ghr_"), Refresh},
		{testhome.HexToken(t), OldStyle},
	}
	for _, c := range cases {
		res, _ := find(t, testhome.New(t), map[string]string{"GH_TOKEN": c.token})
		if len(res.Tokens) != 1 || res.Tokens[0].Kind != c.kind {
			t.Errorf("a token starting %q: got %+v, want kind %d", c.token[:4], res.Tokens, c.kind)
		}
	}
	for _, filler := range []string{"ghp_" + strings.Repeat("x", 36), "ghp_<token>", "xxxx", "changeme", "<token>", "${TOKEN}", "ghp_"} {
		res, _ := find(t, testhome.New(t), map[string]string{"GH_TOKEN": filler})
		if len(res.Tokens) != 0 {
			t.Errorf("the placeholder %q was reported as a token", filler)
		}
	}
}

// A token stored where a user name belongs is never kept as a name.
func TestTokenInUserFieldIsNotShown(t *testing.T) {
	h := testhome.New(t)
	h.Write(".config/gh/hosts.yml", []byte("github.com:\n  user: "+testhome.GitHubToken(t, "ghp_")+"\n  oauth_token: "+testhome.GitHubToken(t, "gho_")+"\nother.example.com:\n  user: "+testhome.HexToken(t)+"\n"))
	h.Write(".netrc", []byte("machine github.com login "+testhome.HexToken(t)+" password "+testhome.Unique(t, 20)+"\n"))
	res, _ := find(t, h, nil)
	for _, tok := range res.Tokens {
		if tok.User != "" {
			t.Errorf("a token was kept as a user name")
		}
	}
	for _, k := range res.Keychain {
		if k.User != "" {
			t.Errorf("a token was kept as a keychain user name")
		}
	}
	if len(res.Tokens) != 2 || len(res.Keychain) != 1 {
		t.Errorf("%d tokens and %d keychain logins, want 2 and 1", len(res.Tokens), len(res.Keychain))
	}
}

// .netrc: words may be spread over lines, and a line that starts with # is a
// comment even when it is indented.
func TestNetrcGrammar(t *testing.T) {
	h := testhome.New(t)
	h.Write(".netrc", []byte(strings.Join([]string{
		"machine",
		"  github.com",
		"login",
		"  octo-dev",
		"password",
		"  " + testhome.GitHubToken(t, "ghp_"),
		"   # password " + testhome.Alnum(t, 12),
		"machine api.github.com login octo-dev password " + testhome.GitHubToken(t, "gho_"),
		"\t# password old-value",
		"default login octo_corp password " + testhome.GitHubToken(t, "github_pat_"),
	}, "\n")))
	res, problems := find(t, h, nil)
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
	check(t, res,
		fmt.Sprintf("%d github.com octo-dev :1", Classic),
		fmt.Sprintf("%d api.github.com octo-dev :8", OAuth),
		// An enterprise account name can hold an underscore.
		fmt.Sprintf("%d  octo_corp :10", FineGrained),
	)
}

// A host where one user's token is in the file and another's is in the
// keychain lists both.
func TestKeychainUsersBesideStoredTokens(t *testing.T) {
	h := testhome.New(t)
	h.Write(".config/gh/hosts.yml", []byte(fmt.Sprintf(`github.com:
    users:
        in-file:
            oauth_token: %s
        in-keychain:
        active:
    user: active
    oauth_token: %s
`, testhome.GitHubToken(t, "gho_"), testhome.GitHubToken(t, "gho_"))))
	res, _ := find(t, h, nil)
	check(t, res,
		// The token at the top is the active user's.
		fmt.Sprintf("%d github.com active :8", OAuth),
		fmt.Sprintf("%d github.com in-file :4", OAuth),
	)
	if len(res.Keychain) != 1 || res.Keychain[0].User != "in-keychain" {
		t.Errorf("keychain logins: %+v", res.Keychain)
	}
}

// What may be shown as a user or host name. A value that isn't shaped like
// a name is never kept as one.
func TestNameShapes(t *testing.T) {
	for _, good := range []string{"octo-dev", "octo_corp", "a", "User123"} {
		if cleanUser(good) != good {
			t.Errorf("the user name %q was dropped", good)
		}
	}
	for _, bad := range []string{
		"", "has space", "a/b", "semi;colon", "-leading", "name\x1b[31m", strings.Repeat("a", 40), "über",
		"x-access-token", "X-OAuth-Basic", "oauth2", "ghp_" + strings.Repeat("a", 36), strings.Repeat("0123456789abcdef", 2) + "01234567",
	} {
		if got := cleanUser(bad); got != "" {
			t.Errorf("%q was kept as a user name", bad)
		}
	}
	for _, good := range []string{"github.com", "ghe.example.com", "git.internal.example.com:8443", "LOCALHOST"} {
		if cleanHost(good) != strings.ToLower(good) {
			t.Errorf("the host name %q was dropped", good)
		}
	}
	for _, bad := range []string{"", "has space", "a/b", "host:port:more", ".leading", "ghp_" + strings.Repeat("a", 36), strings.Repeat("0123456789abcdef", 2) + "01234567", "host\x07"} {
		if got := cleanHost(bad); got != "" {
			t.Errorf("%q was kept as a host name", bad)
		}
	}
}

// A hosts.yml built to repeat itself through aliases can't stall the scan or
// flood the output.
func TestHostsFileBombIsStopped(t *testing.T) {
	h := testhome.New(t)
	var b strings.Builder
	b.WriteString("base: &u\n  users:\n")
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&b, "    user%d:\n", i)
	}
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&b, "host%d.example.com: *u\n", i)
	}
	h.Write(".config/gh/hosts.yml", []byte(b.String()))

	start := time.Now()
	res, problems := find(t, h, nil)
	// Far above what it takes, for the race detector on a busy machine.
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("the scan took %s", took)
	}
	if len(res.Keychain) > maxLogins || len(problems) != 1 || !strings.Contains(problems[0].Reason, "more than 2,000 logins") {
		t.Errorf("%d keychain logins, problems %v", len(res.Keychain), problems)
	}
}
