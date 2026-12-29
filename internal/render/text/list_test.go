package text_test

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/render/text"
	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/scan/finders"
	"github.com/Allgoodok/credfall/internal/testhome"
)

var now = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

// colourCode matches the terminal codes the printer writes, and no others:
// bold, bold cyan, yellow, faint, and the code that ends each of them.
var colourCode = regexp.MustCompile(`\x1b\[(0|1|1;36|33|2)m`)

func list(t *testing.T, h *testhome.Home, env map[string]string, verbose bool) string {
	t.Helper()
	if env == nil {
		env = map[string]string{}
	}
	var out bytes.Buffer
	res := finders.Run(scan.Home{Dir: h.Dir, Env: env, Confined: true}, now)
	text.List(&out, res, text.Options{Verbose: verbose})

	// Colour changes nothing but the colour: with the codes taken out, the
	// coloured result is the plain one, byte for byte. So everything the
	// other tests show for the plain text holds for the coloured text.
	var coloured bytes.Buffer
	text.List(&coloured, res, text.Options{Verbose: verbose, Color: true})
	if stripped := colourCode.ReplaceAllString(coloured.String(), ""); stripped != out.String() {
		t.Errorf("the coloured result differs from the plain one:\n%q\n--- plain ---\n%q", stripped, out.String())
	}
	if strings.ContainsRune(colourCode.ReplaceAllString(coloured.String(), ""), '\x1b') {
		t.Errorf("the coloured result holds a terminal code that the printer didn't write:\n%q", coloured.String())
	}
	if strings.ContainsRune(out.String(), '\x1b') {
		t.Errorf("the plain result holds a terminal code:\n%q", out.String())
	}
	return out.String()
}

func expect(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q", w)
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

func awsPair(t *testing.T, prefix string) string {
	return fmt.Sprintf("aws_access_key_id = %s\naws_secret_access_key = %s\n", testhome.AWSKeyID(t, prefix, testhome.AcmeAccount), testhome.AWSSecret(t))
}

// Every kind of AWS line: where a key is, what it can become, what can't be
// used and what couldn't be checked.
func TestListAWS(t *testing.T) {
	h := testhome.New(t)
	var config strings.Builder
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&config, "[profile role-%d]\nrole_arn = arn:aws:iam::444455556666:role/Role%d\nsource_profile = base\n", i, i)
	}
	config.WriteString(`[profile needs-mfa]
role_arn = arn:aws:iam::111122223333:role/Admin
source_profile = other
mfa_serial = arn:aws:iam::111122223333:mfa/dev
[profile second-hop]
role_arn = arn:aws:iam::777788889999:role/Audit
source_profile = needs-mfa
[sso-session corp]
sso_start_url = https://acme.awsapps.com/start/
[profile dev]
sso_session = corp
sso_account_id = 111122223333
sso_role_name = Developer
[profile through-sso]
role_arn = arn:aws:iam::777788889999:role/Ops
source_profile = dev
[profile vault]
credential_process = /usr/local/bin/get-keys
`)
	h.Write(".aws/config", []byte(config.String()))
	h.Write(".aws/credentials", []byte("[base]\n"+awsPair(t, "AKIA")+"[other]\n"+awsPair(t, "AKIA")+"[stale]\n"+awsPair(t, "ASIA")+
		"[docs]\naws_access_key_id = <your key id>\naws_secret_access_key = changeme\n[half]\naws_access_key_id = "+testhome.AWSKeyID(t, "AKIA", testhome.AcmeAccount)+"\n"))
	h.Write(".aws/sso/cache/a.json", []byte(`{"startUrl":"https://acme.awsapps.com/start","accessToken":"`+testhome.Unique(t, 80)+`","expiresAt":"2026-12-29T20:00:00Z"}`))
	h.Write(".aws/sso/cache/b.json", []byte(`{"startUrl":"https://old.awsapps.com/start","accessToken":"`+testhome.Unique(t, 80)+`","expiresAt":"2026-12-01T08:00:00Z","refreshToken":"`+testhome.Unique(t, 80)+`"}`))
	h.Write(".aws/sso/cache/d.json", []byte(`{"startUrl":"https://third.awsapps.com/start","accessToken":"`+testhome.Unique(t, 80)+`","expiresAt":"2026-12-29T08:00:00Z","refreshToken":"`+testhome.Unique(t, 80)+`","clientId":"`+testhome.Alnum(t, 20)+`","clientSecret":"`+testhome.Unique(t, 80)+`","registrationExpiresAt":"2027-02-01T00:00:00Z"}`))
	h.Write(".aws/login/cache/"+testhome.LoginCacheName("s"), []byte(`{"accessToken":{"accessKeyId":"`+testhome.AWSKeyID(t, "ASIA", testhome.AcmeAccount)+`","secretAccessKey":"`+testhome.AWSSecret(t)+`","sessionToken":"`+testhome.Unique(t, 80)+`","accountId":"111122223333","expiresAt":"2026-12-29T09:30:00Z"},"refreshToken":"`+testhome.Unique(t, 80)+`","dpopKey":"`+testhome.Unique(t, 80)+`"}`))
	h.Write(".aws/cli/cache/c.json", []byte(`{"Credentials":{"AccessKeyId":"`+testhome.AWSKeyID(t, "ASIA", testhome.AcmeAccount)+`","SecretAccessKey":"`+testhome.AWSSecret(t)+`","SessionToken":"`+testhome.Unique(t, 80)+`","Expiration":"2026-12-29T11:00:00Z"}}`))

	env := map[string]string{"AWS_ACCESS_KEY_ID": testhome.AWSKeyID(t, "AKIA", testhome.AcmeStagingAccount), "AWS_SECRET_ACCESS_KEY": testhome.AWSSecret(t)}
	out := list(t, h, env, true)
	expect(t, out,
		// base, other, the key in the environment, the valid sign-in, and
		// the expired sign-in and login that can be renewed without the
		// user. The temporary key with no token, and the expired ones that
		// nothing can renew, don't count.
		"Found 6 credentials on this laptop: 6 AWS.\n",
		`temporary key saved by "aws login" in ~/.aws/login/cache/`,
		"expired 29 December 2026 09:30 UTC, but the refresh token stored beside it may still renew it without the user\n",
		"AWS SSO sign-in (third.awsapps.com)\n     saved in ~/.aws/sso/cache/d.json. Its access token expired 29 December 2026 08:00 UTC, but the refresh token stored beside it may still renew it without the user\n",
		`profile "base"`+"\n",
		`can become role Role1 in account 4444…6666 (configured: profile "role-1", ~/.aws/config line 2)`+"\n",
		`can become role Role10 in account 4444…6666`,
		"     and 2 more\n",
		`can become role Admin in account 1111…3333 (configured: profile "needs-mfa", ~/.aws/config line 38). MFA is set locally; the role may not enforce it`+"\n",
		`can become role Audit in account 7777…9999 through role Admin (configured: profile "second-hop", ~/.aws/config line 42)`+"\n",
		"long-term key in the environment (AWS_ACCESS_KEY_ID)\n",
		"account 4444…6666 (guessed from the key ID)\n",
		`AWS SSO sign-in "corp" (acme.awsapps.com)`+"\n",
		"saved in ~/.aws/sso/cache/a.json, valid until 29 December 2026 20:00 UTC\n",
		`opens at least role Developer in account 1111…3333 (configured: profile "dev", ~/.aws/config line 48)`+"\n",
		`can become role Ops in account 7777…9999 through role Developer (configured: profile "through-sso", ~/.aws/config line 51)`+"\n",
		"the sign-in may allow more than the config lists\n",
		"NOT USABLE\n",
		`, profile "stale": a temporary key with no session token`+"\n",
		": expired\n",
		"AWS SSO sign-in (old.awsapps.com): expired 1 December 2026, and nothing stored here can renew it\n",
		"COULDN'T CHECK\n",
		`~/.aws/config line 54: profile "vault" gets its keys from another program, which is never run`+"\n",
		"Ignored 1 documentation example or placeholder.\n",
		"Ignored 1 incomplete AWS key pair. A key ID alone is an identifier, not a secret.\n",
	)
	if strings.Contains(out, "Role11") || strings.Contains(out, "Role12") {
		t.Errorf("more than 10 destinations are listed for one credential")
	}
	if strings.Contains(strings.ToLower(out), "safe") {
		t.Errorf("the output must never say the user is safe")
	}
}

// Every kind of GitHub and SSH line.
func TestListGitHubAndSSH(t *testing.T) {
	h := testhome.New(t)
	h.Write(".config/gh/hosts.yml", []byte("github.com:\n  user: octo-dev\n  git_protocol: ssh\nghe.example.com:\n  user: work\n  oauth_token: "+testhome.GitHubToken(t, "gho_")+"\n"))
	token := testhome.GitHubToken(t, "ghp_")
	h.Write(".git-credentials", []byte("https://octo-dev:"+token+"@github.com\nhttps://me:"+testhome.Alnum(t, 20)+"@gitlab.example.com\n"))
	h.Write(".netrc", []byte("machine github.com login octo-dev password "+token+"\n"))

	main, ca := testhome.Ed25519(t), testhome.Ed25519(t)
	h.Write(".ssh/id_ed25519", main.OpenSSH(t))
	h.WriteMode(".ssh/id_ed25519-cert.pub", main.Cert(t, ca, []string{"deploy"}, now.Add(-24*time.Hour)), 0o644)
	h.Write(".ssh/fleet", testhome.RSA(t).OpenSSH(t))
	h.Write(".ssh/unused", testhome.ECDSA(t).OpenSSHLocked(t))
	h.Write(".ssh/wild", testhome.Ed25519(t).OpenSSH(t))
	h.WriteMode(".ssh/agent.pub", testhome.Ed25519(t).PublicLine("in the agent"), 0o644)
	h.Write(".ssh/id_ed25519_sk", testhome.Hardware(t).Private)
	h.Mkdir(".ssh/sockets")
	var config strings.Builder
	config.WriteString(`Host github.com
  IdentityFile ~/.ssh/id_ed25519
Host bare
  HostName bare.example.com
  Port 2222
Host inner
  HostName inner.example.com
  User root
  ProxyJump bare,outer.example.com
  IdentityFile ~/.ssh/id_ed25519
Host agent-host
  IdentityFile ~/.ssh/agent.pub
Host *.fleet.example.com
  IdentityFile ~/.ssh/wild
`)
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&config, "Host node-%d\n  IdentityFile ~/.ssh/fleet\n", i)
	}
	h.Write(".ssh/config", []byte(config.String()))

	out := list(t, h, map[string]string{"GITHUB_TOKEN": token}, true)
	expect(t, out,
		"Found 6 credentials on this laptop: 2 GitHub, 4 SSH.\n",
		"GitHub OAuth token for ghe.example.com, user work\n",
		"     in ~/.config/gh/hosts.yml line 6\n",
		"     the kind GitHub CLI stores; long-lived\n",
		// One token in three places is one credential.
		"GitHub classic personal token for github.com, user octo-dev\n     in ~/.git-credentials line 1\n     same token also in ~/.netrc line 1\n     same token also in the environment (GITHUB_TOKEN)\n",
		"     what it opens: unknown offline\n",
		"GitHub CLI login for github.com, user octo-dev: token held in the keychain, not checked\n",
		"Ignored 1 stored login for hosts other than GitHub. They are out of scope.\n",

		"SSH key ~/.ssh/id_ed25519\n",
		"has a certificate for users deploy, expired 28 December 2026\n",
		"opens GitHub over SSH (configured: ~/.ssh/config line 2). What it reaches there: unknown offline\n",
		// No IdentityFile for this host, so its default-named key is a guess.
		"may open bare.example.com:2222 (alias bare) (guessed: the config names no key, and ssh tries this default name)\n",
		"opens inner.example.com (alias inner) as root through bare.example.com, then outer.example.com (configured: ~/.ssh/config line 10)\n",
		"SSH key ~/.ssh/fleet\n",
		"opens node-1 (configured: ~/.ssh/config line 16)\n",
		"opens node-10 (configured: ~/.ssh/config line 34)\n     and 2 more\n",
		// A pattern is not one server, and is shown as a pattern.
		"SSH key ~/.ssh/wild\n",
		"opens any host matching *.fleet.example.com (configured: ~/.ssh/config line 14)\n",
		"SSH key ~/.ssh/unused\n",
		"locked with a passphrase",
		"what it opens: unknown. No config line that was read names it\n",
		"~/.ssh/sockets: a folder. Files in it are read only if the SSH config names them\n",
		"PRIVATE HALF HELD ELSEWHERE\n  agent-host uses ~/.ssh/agent.pub, a public key. The private half is not in a file here: a password manager or ssh-agent may hold it.\n",
		"HARDWARE KEYS\n  ~/.ssh/id_ed25519_sk: useless without the physical key. Not counted.\n",
	)
}

// Hostile names: terminal codes and markup in a host name, a profile and a
// file name never reach the terminal as they are.
func TestListEscapesHostileNames(t *testing.T) {
	h := testhome.New(t)
	h.Write(".aws/credentials", []byte("[evil\x1b[31m<script>alert(1)</script>\x07]\n"+awsPair(t, "AKIA")))
	h.Write(".aws/config", []byte("[sso-session bad\x1b[0;title\x07]\nsso_start_url = https://acme.awsapps.com/start\n[profile s\x1b[2J]\nsso_session = bad\x1b[0;title\x07\nsso_account_id = 111122223333\nsso_role_name = Dev\n"))
	h.Write(".aws/sso/cache/a.json", []byte(`{"startUrl":"https://acme.awsapps.com/start","accessToken":"`+testhome.Unique(t, 80)+`","expiresAt":"2026-12-30T20:00:00Z"}`))
	h.Write(".ssh/key\x1b[5mblink", testhome.Ed25519(t).OpenSSH(t))
	h.Write(".ssh/config", []byte("Host evil\x1b[2J<b>\n  HostName <script>alert(1)</script>\x1b[0m.example.com\n  User root\x07\x1b[1m\n  Port 22\x1b[7m\n  ProxyJump jump\x1b[4m\n  IdentityFile ~/.ssh/key\x1b[5mblink\n"))

	for _, verbose := range []bool{false, true} {
		out := list(t, h, nil, verbose)
		for _, bad := range []string{"\x1b", "\x07"} {
			if strings.Contains(out, bad) {
				t.Errorf("a raw control character reached the output: %q", bad)
			}
		}
		expect(t, out,
			`profile "evil\x1b[31m<script>alert(1)</script>\x07"`,
			`AWS SSO sign-in "bad\x1b[0;title\x07" (acme.awsapps.com)`,
			`opens at least role Dev in account 1111…3333 (configured: profile "s\x1b[2J", ~/.aws/config line 5)`,
			`SSH key ~/.ssh/key\x1b[5mblink`,
			// A port that isn't a number is not shown at all.
			`opens <script>alert(1)</script>\x1b[0m.example.com (alias evil\x1b[2J<b>) as root\x07\x1b[1m through jump\x1b[4m (configured: ~/.ssh/config line 6)`,
		)
	}
}

// Nothing found: say what was looked at, and never that the user is safe.
func TestListNothingFound(t *testing.T) {
	out := list(t, testhome.New(t), nil, false)
	expect(t, out,
		"No usable AWS, GitHub or SSH keys found in the standard places.\n",
		"Checked: ~/.ssh\n",
		"Not on this machine: ~/.aws/config, ~/.aws/credentials, ~/.aws/cli/cache, ~/.aws/login/cache, ~/.aws/sso/cache, ~/.config/gh/hosts.yml, ~/.git-credentials, ~/.config/git/credentials, ~/.netrc\n",
		"No connections were made. No key values are shown or saved.\n",
	)
	if strings.Contains(strings.ToLower(out), "safe") {
		t.Errorf("the output must never say the user is safe")
	}
}

// Wording that must not claim more than the files say.
func TestListWording(t *testing.T) {
	h := testhome.New(t)
	k := testhome.Ed25519(t)
	h.Write(".ssh/id_ed25519", testhome.Ed25519(t).OpenSSH(t))
	h.Write(".ssh/deploy", k.OpenSSH(t))
	h.WriteMode(".ssh/deploy.pub", k.PublicLine("deploy"), 0o644)
	h.Write(".ssh/everywhere", testhome.Ed25519(t).OpenSSH(t))
	h.Write(".ssh/in-match", testhome.Ed25519(t).OpenSSH(t))
	h.Write(".ssh/config", []byte(`Host github.com
  User git
Host via-pub
  IdentityFile ~/.ssh/deploy.pub
Match host prod
  IdentityFile ~/.ssh/in-match
Host *
  IdentityFile ~/.ssh/everywhere
`))
	h.Write(".git-credentials", []byte("https://me:"+testhome.Alnum(t, 14)+"@github.com\nhttps://me:"+testhome.Alnum(t, 14)+"@ghe.example.com\n"))
	h.Write(".config/gh/hosts.yml", []byte("ghe.example.com:\n  user: me\n  oauth_token: "+testhome.GitHubToken(t, "ghu_")+"\n"))

	out := list(t, h, nil, false)
	expect(t, out,
		// The config names the public half, and the private half is in a
		// file here: the host is linked to the private key.
		"SSH key ~/.ssh/deploy\n",
		"opens via-pub (configured: ~/.ssh/config line 4)\n",
		// "Host *" names a key for every host. That is said once, first.
		"SSH key ~/.ssh/everywhere\n     ssh-ed25519, no passphrase, "+"SHA256:",
		"     is offered to every host ssh connects to (configured: ~/.ssh/config line 8)\n     opens GitHub over SSH (configured: ~/.ssh/config line 8)",
		"what it opens: unknown. A Match block that was skipped names it (~/.ssh/config line 6)\n",
		// Only github.com stopped taking passwords.
		"GitHub stored password for github.com\n     in ~/.git-credentials line 1\n     not shaped like a token. GitHub stopped accepting passwords for git in 2021\n",
		"GitHub stored password for ghe.example.com\n     in ~/.git-credentials line 2\n     not shaped like a token\n",
		"GitHub App user token for ghe.example.com, user me\n     in ~/.config/gh/hosts.yml line 3\n     this kind normally lasts 8 hours\n",
	)
	for _, unwanted := range []string{"PRIVATE HALF HELD ELSEWHERE", "No config line names it", "has probably expired"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("output has %q", unwanted)
		}
	}

	// A default-named key for github.com is a guess, and is worded as one.
	bare := testhome.New(t)
	bare.Write(".ssh/id_ed25519", testhome.Ed25519(t).OpenSSH(t))
	bare.Write(".ssh/config", []byte("Host github.com\n  User git\n"))
	expect(t, list(t, bare, nil, false), "may open GitHub over SSH (guessed: the config names no key, and ssh tries this default name). What it reaches there: unknown offline\n")
}

// Colour marks what kind of line it is. Each coloured line still says the
// same in words.
func TestListColour(t *testing.T) {
	h := testhome.New(t)
	h.Write(".aws/credentials", []byte("[default]\n"+awsPair(t, "AKIA")+"[stale]\n"+awsPair(t, "ASIA")))
	h.Write(".aws/config", []byte("[profile tool]\ncredential_process = /bin/true\n"))
	h.Write(".ssh/id_ed25519", testhome.Ed25519(t).OpenSSH(t))
	h.Write(".ssh/config", []byte("Host web\n  IdentityFile ~/.ssh/id_ed25519\n"))
	res := finders.Run(scan.Home{Dir: h.Dir, Env: map[string]string{}, Confined: true}, now)
	var out bytes.Buffer
	text.List(&out, res, text.Options{Verbose: true, Color: true})
	expect(t, out.String(),
		// Bold: the first line and each section name.
		"\x1b[1mFound 2 credentials on this laptop: 1 AWS, 1 SSH.\x1b[0m\n",
		"\n\x1b[1mAWS\x1b[0m\n", "\n\x1b[1mNOT USABLE\x1b[0m\n", "\n\x1b[1mCOULDN'T CHECK\x1b[0m\n",
		// Cyan: each credential. The indent before it is not coloured.
		"\n  \x1b[1;36mSSH key ~/.ssh/id_ed25519\x1b[0m\n",
		// Plain: what a file says.
		"\n     opens web (configured: ~/.ssh/config line 2)\n",
		// Yellow: a guess, something unknown, or something not checked.
		"\n     \x1b[33maccount ", "(guessed from the key ID)\x1b[0m\n",
		"\n     \x1b[33mwhat else it opens: unknown offline\x1b[0m\n",
		"\n  \x1b[33m~/.aws/config line 2: profile \"tool\" gets its keys from another program, which is never run\x1b[0m\n",
		// Faint: what doesn't count.
		"\n  \x1b[2mAWS key ASIA", ": a temporary key with no session token\x1b[0m\n",
		"\n\x1b[2mChecked: ~/.aws/config, ~/.aws/credentials, ~/.ssh\x1b[0m\n",
		// The last line is a promise, and stays plain.
		"\n"+text.Footer+"\n",
	)
	// No colour runs over the end of a line or is left open.
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Count(line, "\x1b[") != 0 && (strings.Count(line, "\x1b[") != 2 || !strings.HasSuffix(line, "\x1b[0m")) {
			t.Errorf("a colour is not closed on its own line: %q", line)
		}
	}
}
