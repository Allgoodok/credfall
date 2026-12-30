package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/render/text"
	"github.com/Allgoodok/credfall/internal/report"
	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/scan/finders"
	"github.com/Allgoodok/credfall/internal/share"
	"github.com/Allgoodok/credfall/internal/testhome"
)

// leakHome is an invented home directory with a unique generated value in
// every place a secret can be, including broken files and the wrong fields.
type leakHome struct {
	*testhome.Home
	t *testing.T
	// secrets are the values that must never appear in any output.
	secrets []string
	// keyIDs are AWS access key IDs. They are identifiers, not secrets, but
	// are only ever shown with the middle removed.
	keyIDs []string
	// privateFiles are the contents of private key files.
	privateFiles [][]byte
	// env is an environment with a secret in every variable that holds one.
	env map[string]string
}

// s returns a new secret value of n characters and remembers it.
func (l *leakHome) s(n int) string {
	v := testhome.Unique(l.t, n)
	l.secrets = append(l.secrets, v)
	return v
}

// tok returns a new GitHub token and remembers it.
func (l *leakHome) tok(prefix string) string {
	v := testhome.GitHubToken(l.t, prefix)
	l.secrets = append(l.secrets, v)
	return v
}

func (l *leakHome) hexTok() string {
	v := testhome.HexToken(l.t)
	l.secrets = append(l.secrets, v)
	return v
}

func (l *leakHome) keyID(prefix string) string {
	id := testhome.AWSKeyID(l.t, prefix, testhome.AcmeAccount)
	l.keyIDs = append(l.keyIDs, id)
	return id
}

func (l *leakHome) json(doc any) []byte {
	data, err := json.Marshal(doc)
	if err != nil {
		l.t.Fatal(err)
	}
	return data
}

func (l *leakHome) private(rel string, data []byte) {
	l.Write(rel, data)
	l.privateFiles = append(l.privateFiles, data)
}

func newLeakHome(t *testing.T) *leakHome {
	t.Helper()
	l := &leakHome{Home: testhome.New(t), t: t}
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)

	// AWS: the credentials file.
	l.Write(".aws/credentials", []byte(strings.Join([]string{
		"aws_secret_access_key = " + l.s(40), // before any section
		"[default]",
		"aws_access_key_id = " + l.keyID("AKIA"),
		"aws_secret_access_key = " + l.s(40),
		"[temp]",
		"aws_access_key_id = " + l.keyID("ASIA"),
		"aws_secret_access_key = " + l.s(40),
		"aws_session_token = " + l.s(400),
		"[legacy-token]",
		"aws_access_key_id = " + l.keyID("ASIA"),
		"aws_secret_access_key: " + l.s(40),
		"aws_security_token = " + l.s(300),
		"[swapped]", // the secret where the key ID belongs
		"aws_access_key_id = " + l.s(40),
		"aws_secret_access_key = " + l.keyID("AKIA"),
		"[secret-only]",
		"aws_secret_access_key = " + l.s(40) + "   # " + l.s(20),
		"[no-token]",
		"aws_access_key_id = " + l.keyID("ASIA"),
		"aws_secret_access_key = " + l.s(40),
		"[typos]",
		"aws_secret_key = " + l.s(40),
		"password = " + l.s(24),
		"role_arn = " + l.s(40),
		"source_profile = " + l.s(40),
		"mfa_serial = " + l.s(40),
		"sso_account_id = " + l.s(12),
		"sso_start_url = https://user:" + l.s(20) + "@example.com/start",
		"login_session = " + l.s(40),
		"s3 =",
		"    secret = " + l.s(40), // an indented line
		l.s(40),                   // a secret alone on a line
		"[broken",
		"aws_access_key_id = " + l.keyID("AKIA"),
		"aws_secret_access_key = " + l.s(40),
		"[joined]aws_secret_access_key = " + l.s(40),
		"[binary]",
		"aws_access_key_id = " + l.keyID("AKIA"),
		"aws_secret_access_key = " + l.s(40) + "\x00\x1b[31m",
		// A secret where a name belongs: the profile name.
		"[" + l.tok("ghp_") + "]",
		"aws_access_key_id = " + l.keyID("AKIA"),
		"aws_secret_access_key = " + l.s(40),
	}, "\n")))

	// AWS: the config file, which can hold keys too.
	l.Write(".aws/config", []byte(strings.Join([]string{
		"[profile in-config]",
		"aws_access_key_id = " + l.keyID("AKIA"),
		"aws_secret_access_key = " + l.s(40),
		"[profile vault]",
		"credential_process = /usr/local/bin/vault read --token " + l.s(32) + " aws/creds",
		"[sso-session corp]",
		"sso_start_url = https://acme.awsapps.com/start",
		"sso_region = eu-west-1",
		"[profile dev]",
		"sso_session = corp",
		"sso_account_id = 111122223333",
		"sso_role_name = Developer",
		"[profile me]",
		"login_session = arn:aws:iam::111122223333:user/dev",
		"[profile ops]",
		"role_arn = arn:aws:iam::111122223333:role/Ops",
		"source_profile = in-config",
		"external_id = " + l.s(30),
		// Secrets where names belong: a session, a profile and two roles.
		"[sso-session " + l.hexTok() + "]",
		"sso_start_url = https://named.awsapps.com/start",
		"[profile " + l.tok("gho_") + "]",
		"sso_start_url = https://acme.awsapps.com/start",
		"sso_account_id = 111122223333",
		"sso_role_name = " + l.hexTok(),
		"[profile " + l.hexTok() + "]",
		"role_arn = arn:aws:iam::111122223333:role/" + l.hexTok(),
		"source_profile = in-config",
		"credential_process = /bin/true " + l.s(20),
	}, "\n")))
	l.Write(".aws/sso/cache/named.json", l.json(map[string]string{"startUrl": "https://named.awsapps.com/start", "accessToken": l.s(500), "expiresAt": future}))

	// AWS: saved SSO sign-ins.
	l.Write(".aws/sso/cache/valid.json", l.json(map[string]string{
		"startUrl": "https://acme.awsapps.com/start", "region": "eu-west-1", "accessToken": l.s(500), "expiresAt": future,
		"clientId": l.s(30), "clientSecret": l.s(400), "refreshToken": l.s(300), "registrationExpiresAt": future,
	}))
	l.Write(".aws/sso/cache/expired.json", l.json(map[string]string{
		"startUrl": "https://user:" + l.alnum(20) + "@old.awsapps.com/start?token=" + l.alnum(20), "accessToken": l.s(500), "expiresAt": past, "refreshToken": l.s(300),
	}))
	l.Write(".aws/sso/cache/wrong-fields.json", l.json(map[string]string{"startUrl": l.s(60), "accessToken": l.s(500), "expiresAt": l.s(30)}))
	l.Write(".aws/sso/cache/botocore-client-id-eu-west-1.json", l.json(map[string]string{"clientId": l.s(30), "clientSecret": l.s(400), "expiresAt": future}))
	l.Write(".aws/sso/cache/broken.json", []byte(`{"accessToken": "`+l.s(200)+`", "expiresAt": `))
	l.Write(".aws/sso/cache/not-an-object.json", []byte(`["`+l.s(200)+`"]`))

	// AWS: temporary keys saved by the CLI.
	type cliCreds struct{ AccessKeyId, SecretAccessKey, SessionToken, Expiration string }
	type cliUser struct{ AssumedRoleId, Arn string }
	type cliEntry struct {
		Credentials     cliCreds
		AssumedRoleUser cliUser
	}
	l.Write(".aws/cli/cache/live.json", l.json(cliEntry{
		cliCreds{l.keyID("ASIA"), l.s(40), l.s(600), future},
		cliUser{"AROAEXAMPLE:session", "arn:aws:sts::111122223333:assumed-role/Deploy/session"},
	}))
	l.Write(".aws/cli/cache/expired.json", l.json(cliEntry{cliCreds{l.keyID("ASIA"), l.s(40), l.s(600), past}, cliUser{}}))
	l.Write(".aws/cli/cache/wrong-fields.json", l.json(cliEntry{cliCreds{l.s(20), l.s(40), l.s(600), l.s(25)}, cliUser{l.s(30), l.s(80)}}))
	l.Write(".aws/cli/cache/broken.json", []byte(`{"Credentials":{"AccessKeyId":"`+l.keyID("ASIA")+`","SecretAccessKey":"`+l.s(40)+`","SessionToken":"`+l.s(100)))

	// AWS: keys saved by "aws login".
	dpop := testhome.ECDSA(t).LegacyPEM(t)
	l.privateFiles = append(l.privateFiles, dpop)
	login := func(accountID, expires string) []byte {
		return l.json(map[string]any{
			"accessToken": map[string]string{
				"accessKeyId": l.keyID("ASIA"), "secretAccessKey": l.s(40), "sessionToken": l.s(600), "accountId": accountID, "expiresAt": expires,
			},
			"tokenType": "aws_sigv4", "clientId": "arn:aws:signin:::devtools/same-device",
			"refreshToken": l.s(300), "idToken": l.s(700), "dpopKey": string(dpop),
		})
	}
	l.Write(".aws/login/cache/"+testhome.LoginCacheName("arn:aws:iam::111122223333:user/dev"), login("111122223333", future))
	l.Write(".aws/login/cache/"+testhome.LoginCacheName("another session"), login(l.s(12), l.s(20)))

	// GitHub: the CLI's hosts file.
	l.Write(".config/gh/hosts.yml", []byte(strings.Join([]string{
		"github.com:",
		"    oauth_token: " + l.tok("gho_"),
		"    user: octo-dev",
		"    users:",
		"        octo-dev:",
		"            oauth_token: " + l.tok("gho_"),
		"        " + l.tok("ghp_") + ":", // a token where a user name belongs
		"            oauth_token: " + l.hexTok(),
		"ghe.example.com:",
		"    user: " + l.tok("ghp_"),
		"    oauth_token: " + l.tok("github_pat_"),
		l.hexTok() + ":", // a token where a host name belongs
		"    user: someone",
		"anchors.example.com: &a",
		"    oauth_token: " + l.tok("ghu_"),
		"alias.example.com: *a",
		"list.example.com:",
		"    oauth_token: [" + l.tok("ghs_") + "]",
		"unknown-shape.example.com:",
		"    oauth_token: " + l.s(50),
	}, "\n")))

	// GitHub: logins stored by git.
	l.Write(".git-credentials", []byte(strings.Join([]string{
		"https://octo-dev:" + l.tok("ghp_") + "@github.com",
		"https://" + l.tok("github_pat_") + ":x-oauth-basic@github.com",
		"https://" + l.hexTok() + "@github.com",
		"https://octo-dev:" + l.hexTok() + "@gist.github.com",
		"https://someone:" + l.alnum(24) + "@gitlab.example.com",
		"https://octo-dev:" + l.alnum(18) + "@github.com",
		"https://github.com/?access_token=" + l.tok("ghp_"),
		"://" + l.tok("ghp_") + " not an address",
		"https://octo-dev:" + l.tok("ghp_") + "@[broken",
		l.tok("ghr_"),
		// Secrets where a user name and a host name belong.
		"https://" + l.hexTok() + ":" + l.tok("ghp_") + "@github.com",
		"https://octo-dev:" + l.tok("ghp_") + "@" + l.hexTok(),
	}, "\n")))
	l.Write(".config/git/credentials", []byte("https://x-access-token:"+l.tok("ghs_")+"@github.com\n"))

	// GitHub: .netrc.
	l.Write(".netrc", []byte(strings.Join([]string{
		"machine github.com login octo-dev password " + l.tok("ghp_"),
		"machine api.github.com login " + l.tok("gho_") + " password x-oauth-basic",
		`machine uploads.github.com login octo-dev password "` + l.tok("ghp_"),
		"machine ghcr.io login octo-dev account " + l.s(20) + " password " + l.hexTok(),
		"machine other.example.com login me password " + l.s(24),
		"machine github.com login octo-dev password " + l.s(24),
		"macdef init",
		"  echo " + l.tok("ghp_"),
		"",
		"default login anonymous password " + l.tok("ghp_"),
		"machine " + l.hexTok() + " login " + l.hexTok() + " password " + l.tok("ghp_"),
		"   # password " + l.tok("ghp_"),
		"machine",
		"password " + l.tok("ghp_"),
	}, "\n")))

	// SSH: private keys in every format, and a config with secrets in the
	// command lines that are never run.
	ed, rsaKey, ec := testhome.Ed25519(t), testhome.RSA(t), testhome.ECDSA(t)
	l.private(".ssh/id_ed25519", ed.OpenSSH(t))
	l.private(".ssh/id_rsa", rsaKey.OpenSSHLocked(t))
	l.private(".ssh/legacy.pem", rsaKey.LegacyPEM(t))
	l.private(".ssh/work", ec.LegacyPEMLocked(t))
	l.private(".ssh/pkcs8.pem", ec.PKCS8(t))
	l.private(".ssh/putty.ppk", ed.PuTTY(t, 3, false))
	l.private(".ssh/encrypted.p8", testhome.EncryptedPKCS8(t))
	l.private(".ssh/id_ed25519_sk", testhome.Hardware(t).Private)
	l.private("keys/elsewhere.pem", testhome.Ed25519(t).OpenSSH(t))
	pasted := testhome.Ed25519(t).OpenSSH(t)
	l.privateFiles = append(l.privateFiles, pasted)
	truncated := testhome.RSA(t).LegacyPEM(t)
	l.private(".ssh/truncated", truncated[:len(truncated)/2])
	l.Write(".ssh/config", append([]byte(strings.Join([]string{
		"Host bastion",
		"  HostName bastion.example.com",
		"  IdentityFile ~/.ssh/id_ed25519",
		"  IdentityFile ~/keys/elsewhere.pem",
		"  ProxyCommand sshpass -p " + l.s(24) + " ssh -W %h:%p gateway",
		"  SetEnv API_TOKEN=" + l.s(32),
		"  LocalCommand curl -H 'Authorization: Bearer " + l.s(40) + "' https://example.com",
		"Match exec \"vault login " + l.s(30) + "\"",
		"  IdentityFile ~/.ssh/work",
		"Match host x user " + l.s(20),
		"Host github.com",
		"  IdentityFile ~/.ssh/id_rsa",
		// Secrets where names belong: a host, its address, user, port and jump.
		"Host " + l.tok("ghp_"),
		"  HostName " + l.hexTok() + ".example.com",
		"  User " + l.tok("gho_"),
		"  Port " + l.hexTok(),
		"  ProxyJump " + l.tok("ghu_") + "@" + l.hexTok() + ".example.com",
		"  IdentityFile ~/.ssh/pkcs8.pem",
		"Host *." + l.hexTok(),
		"  IdentityFile ~/.ssh/pkcs8.pem",
		"",
	}, "\n")), pasted...))

	// Files that are read only when the environment points at them.
	l.Write("moved/credentials", []byte("[moved-creds]\naws_access_key_id = "+l.keyID("AKIA")+"\naws_secret_access_key = "+l.s(40)+"\n"))
	l.Write("moved/config", []byte("[profile moved-config]\naws_access_key_id = "+l.keyID("AKIA")+"\naws_secret_access_key = "+l.s(40)+"\n"))
	l.Write("moved/login/"+testhome.LoginCacheName("moved"), login("777788889999", future))
	l.Write("moved/gh/hosts.yml", []byte("moved.example.com:\n  user: moved-gh\n  oauth_token: "+l.tok("gho_")+"\n"))
	l.Write("moved/xdg/git/credentials", []byte("https://moved-git:"+l.tok("ghp_")+"@github.com\n"))
	return l
}

// alnum returns a new secret value made only of letters and digits.
func (l *leakHome) alnum(n int) string {
	v := testhome.Alnum(l.t, n)
	l.secrets = append(l.secrets, v)
	return v
}

// leaked reports the first form of a secret found in output, or "".
func leaked(output, secret string) string {
	raw := []byte(secret)
	var decimal, goHex []string
	for _, b := range raw {
		decimal = append(decimal, fmt.Sprint(b))
		goHex = append(goHex, fmt.Sprintf("0x%02x", b))
	}
	forms := map[string]string{
		"plain":                      secret,
		"base64":                     base64.StdEncoding.EncodeToString(raw),
		"base64 without padding":     base64.RawStdEncoding.EncodeToString(raw),
		"URL-safe base64":            base64.URLEncoding.EncodeToString(raw),
		"URL-safe base64, unpadded":  base64.RawURLEncoding.EncodeToString(raw),
		"hexadecimal":                hex.EncodeToString(raw),
		"upper-case hexadecimal":     strings.ToUpper(hex.EncodeToString(raw)),
		"URL-encoded":                url.QueryEscape(secret),
		"URL-encoded as a path":      url.PathEscape(secret),
		"decimal bytes":              strings.Join(decimal, " "),
		"decimal bytes with commas":  strings.Join(decimal, ","),
		"decimal bytes, Go notation": strings.Join(decimal, ", "),
		"bytes in Go notation":       strings.Join(goHex, ", "),
	}
	lower := strings.ToLower(output)
	for name, form := range forms {
		if strings.Contains(output, form) {
			return name
		}
		// A value may be printed in another letter case, as host names are.
		if strings.Contains(lower, strings.ToLower(form)) {
			return name + ", in another letter case"
		}
	}
	// Any eight characters in a row: a value cut short or shown in part.
	const window = 8
	for i := 0; i+window <= len(secret); i++ {
		if strings.Contains(output, secret[i:i+window]) {
			return "a piece of the value"
		}
	}
	// The same in any letter case, with a longer piece so that chance
	// matches stay out.
	const loose = 10
	lowSecret := strings.ToLower(secret)
	for i := 0; i+loose <= len(lowSecret); i++ {
		if strings.Contains(lower, lowSecret[i:i+loose]) {
			return "a piece of the value, in another letter case"
		}
	}
	return ""
}

func (l *leakHome) check(t *testing.T, what, output string) {
	t.Helper()
	for i, secret := range l.secrets {
		if form := leaked(output, secret); form != "" {
			t.Errorf("%s: secret number %d was printed (%s)", what, i, form)
		}
	}
	for _, id := range l.keyIDs {
		if strings.Contains(output, id) {
			t.Errorf("%s: a whole AWS key ID was printed", what)
		}
	}
	const window = 12
	for _, file := range l.privateFiles {
		body := testhome.Body(file)
		for i := 0; i+window <= len(body); i++ {
			if strings.Contains(output, body[i:i+window]) {
				t.Errorf("%s: a piece of a private key file was printed", what)
				break
			}
		}
	}
}

// Blocker 1: the leak test. Run every command with every kind of output over
// a home directory that has a unique value in every secret position, and
// search everything printed for each value and its encoded forms.
func TestBlocker1NoSecretIsEverPrinted(t *testing.T) {
	l := newLeakHome(t)
	if len(l.secrets) < 90 || len(l.privateFiles) < 10 {
		t.Fatalf("the invented home has only %d secrets and %d private key files", len(l.secrets), len(l.privateFiles))
	}

	commands := [][]string{
		{"scan", "--home", l.Dir},
		{"scan", "--home", l.Dir, "--verbose"},
		{"--home", l.Dir},
		{"--home=" + l.Dir, "--verbose"},
		{"scan", "--home", l.Dir, "--json"},
		{"scan", "--home", l.Dir, "--share"},
		{"scan", "--home", l.Dir, "--share", "--verbose"},
		{"--home", l.Dir, "--share", "--json"},
		{"version"},
		{"help"},
		{"scan", "--home", l.Dir, "--no-such-flag"},
		{"scan", "--home", l.Dir, "stray"},
		{"no-such-command", "--home", l.Dir},
	}
	var scanOutput string
	for _, args := range commands {
		_, out, errOut := credfall(t, args...)
		l.check(t, "credfall "+args[0], out+errOut)
		if len(args) == 4 && args[1] == "--home" && args[3] == "--verbose" {
			scanOutput = out
		}
	}

	// The picture: what "map" prints, and the page and data it serves.
	// "demo" reads nothing, and is run with this home directory as HOME to
	// show it.
	for _, args := range [][]string{
		{"map", "--no-open", "--home", l.Dir},
		{"map", "--no-open", "--share", "--home", l.Dir},
		{"demo", "--no-open"},
	} {
		p := browse(t, map[string]string{"HOME": l.Dir}, false, args...)
		if p.code != exitOK || len(p.files["/data.json"]) < 1000 {
			t.Fatalf("credfall %s served no picture: exit %d", args[0], p.code)
		}
		l.check(t, "the picture of credfall "+args[0], p.all())
		// The same 42 credentials and 49 things as the text below.
		if args[0] == "map" && !strings.Contains(p.files["/data.json"], `"headline":"42 keys. At least 49 things fall."`) {
			t.Errorf("credfall %s: the picture is not of the invented home", args[0])
		}
	}

	// The test proves nothing unless the files were read. Each of these
	// lines comes from one of the places a secret sits in.
	for _, want := range []string{
		// 14 AWS, 21 GitHub and 7 SSH credentials.
		"  42 credentials  →  at least 49 things they open  →  5 lead further\n",
		`profile "default"`, `profile "in-config"`, `profile "swapped"`, `profile "binary"`,
		`temporary key saved by "aws login"`, "temporary key saved by the AWS CLI",
		`AWS SSO sign-in "corp" (acme.awsapps.com)`, "AWS SSO sign-in (old.awsapps.com): expired",
		"a temporary key with no session token",
		`profile "vault" gets its keys from another program, which is never run`,
		"~/.config/gh/hosts.yml line 2", "~/.git-credentials line 1", "~/.config/git/credentials line 1", "~/.netrc line 1",
		"GitHub CLI login for list.example.com: token held in the keychain, not checked",
		`"Match exec" is never run`, "this host is reached through a ProxyCommand, which is never run",
		"opens GitHub over SSH", "SSH key ~/keys/elsewhere.pem",
		"~/.aws/sso/cache/broken.json: isn't valid JSON", "~/.aws/cli/cache/broken.json: isn't valid JSON",
		"~/.ssh/truncated line 1: private key header with no valid key body",
		// The name fields that hold a secret were read, and hidden.
		`profile "[hidden: shaped like a secret]"`, `AWS SSO sign-in "[hidden: shaped like a secret]" (named.awsapps.com)`,
		"opens at least role [hidden: shaped like a secret] in account 1111…3333",
		"can become role [hidden: shaped like a secret] in account 1111…3333",
		"opens [hidden: shaped like a secret] as [hidden: shaped like a secret] through [hidden: shaped like a secret] (configured: ~/.ssh/config line 18)",
		"opens any host matching [hidden: shaped like a secret]",
		"A Match block that was skipped names it (~/.ssh/config line 9)",
		"GitHub classic personal token for github.com\n     in ~/.git-credentials line 11",
		"GitHub classic personal token, user octo-dev\n     in ~/.git-credentials line 12",
		"GitHub classic personal token\n     in ~/.netrc line 11",
		"GitHub classic personal token, user anonymous\n     in ~/.netrc line 10",
	} {
		if !strings.Contains(scanOutput, want) {
			t.Errorf("the scan of the invented home lacks %q", want)
		}
	}
	if t.Failed() {
		t.Logf("scan output:\n%s", scanOutput)
	}
}

// The environment holds secrets too. A scan with --home never reads the real
// environment, so these positions are tested one level down, where the
// environment is passed in as a value.
func TestBlocker1NoSecretFromTheEnvironmentIsPrinted(t *testing.T) {
	l := newLeakHome(t)
	environments := []map[string]string{
		{
			"AWS_ACCESS_KEY_ID": l.keyID("ASIA"), "AWS_SECRET_ACCESS_KEY": l.s(40), "AWS_SESSION_TOKEN": l.s(500),
			"GH_TOKEN": l.tok("ghp_"), "GITHUB_TOKEN": l.tok("github_pat_"), "USER": "dev",
		},
		// The wrong way round, and values of no known shape.
		{
			"AWS_ACCESS_KEY_ID": l.s(40), "AWS_SECRET_ACCESS_KEY": l.keyID("AKIA"), "AWS_SESSION_TOKEN": l.s(500),
			"GH_TOKEN": l.s(40), "GITHUB_TOKEN": l.hexTok(),
		},
		// Paths that the environment moves.
		{
			"AWS_SHARED_CREDENTIALS_FILE": l.Path("moved/credentials"), "AWS_CONFIG_FILE": "~/moved/config",
			"AWS_LOGIN_CACHE_DIRECTORY": l.Path("moved/login"), "GH_CONFIG_DIR": l.Path("moved/gh"),
			"XDG_CONFIG_HOME": l.Path("moved/xdg"), "AWS_SECRET_ACCESS_KEY": l.s(40),
		},
		// The same, pointing at the wrong files, all of them full of secrets.
		{
			"AWS_SHARED_CREDENTIALS_FILE": l.Path(".aws/config"), "AWS_CONFIG_FILE": l.Path(".aws/credentials"),
			"AWS_LOGIN_CACHE_DIRECTORY": l.Path(".aws/cli/cache"), "GH_CONFIG_DIR": l.Path(".aws/sso/cache"),
			"XDG_CONFIG_HOME": l.Path(".ssh"),
		},
	}
	// What each environment must lead to in the output.
	used := [][]string{
		{"the environment (AWS_ACCESS_KEY_ID)", "the environment (GH_TOKEN)", "the environment (GITHUB_TOKEN)", "temporary key in the environment"},
		{"key in the environment (AWS_ACCESS_KEY_ID)", "GitHub token of an unrecognised kind\n     in the environment (GH_TOKEN)", "GitHub old-style token\n     in the environment (GITHUB_TOKEN)"},
		{`profile "moved-creds"`, `profile "moved-config"`, "logs in to account 7777…9999 (", "for moved.example.com, user moved-gh", "for github.com, user moved-git"},
		{`profile "profile in-config"`, "~/.aws/sso/cache/hosts.yml", "~/.ssh/git/credentials"},
	}
	for i, env := range environments {
		res := finders.Run(scan.Home{Dir: l.Dir, Env: env, Confined: true}, time.Now())
		// Each way of showing the result, with real names and with the
		// names replaced for sharing.
		for _, shared := range []bool{false, true} {
			rep := report.Build(res)
			if shared {
				rep = report.Replaced(rep, report.Build(share.Apply(res)))
			}
			for _, opts := range []text.Options{{}, {Verbose: true}, {Verbose: true, Color: true}} {
				var out bytes.Buffer
				text.Print(&out, rep, opts)
				l.check(t, fmt.Sprintf("environment %d, shared %v, text %+v", i, shared, opts), out.String())
				if opts.Color || shared {
					// These are checked for leaks above. The lines below
					// are compared with the plain text.
					continue
				}
				// The test proves nothing unless each variable was acted on.
				for _, want := range used[i] {
					if !strings.Contains(out.String(), want) {
						t.Errorf("environment %d: the output lacks %q", i, want)
					}
				}
			}
			var out bytes.Buffer
			if err := text.JSON(&out, rep); err != nil {
				t.Fatalf("the report can't be written as JSON: %v", err)
			}
			l.check(t, fmt.Sprintf("environment %d, shared %v, --json", i, shared), out.String())
			// The report itself must hold no secret, however it is printed.
			// This is what the picture will be built from.
			l.check(t, fmt.Sprintf("environment %d, shared %v, report %%+v", i, shared), fmt.Sprintf("%+v", rep))
			l.check(t, fmt.Sprintf("environment %d, shared %v, report %%#v", i, shared), fmt.Sprintf("%#v", rep))
		}

		// What the finders return must hold no secret either, however it is
		// printed.
		l.check(t, fmt.Sprintf("environment %d, %%+v", i), fmt.Sprintf("%+v", res))
		l.check(t, fmt.Sprintf("environment %d, %%#v", i), fmt.Sprintf("%#v", res))
		data, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("the result can't be written as JSON: %v", err)
		}
		l.check(t, fmt.Sprintf("environment %d, JSON", i), string(data))
	}
}

// The check itself must work: a value printed in any of the forms is caught.
func TestLeakCheckCatchesLeaks(t *testing.T) {
	secret := testhome.Unique(t, 40)
	raw := []byte(secret)
	for name, output := range map[string]string{
		"plain":      "key: " + secret,
		"base64":     base64.StdEncoding.EncodeToString(raw),
		"hex":        hex.EncodeToString(raw),
		"url":        "?k=" + url.QueryEscape(secret),
		"bytes":      fmt.Sprint(raw),
		"go bytes":   fmt.Sprintf("%#v", raw),
		"cut short":  secret[:12] + "…",
		"the middle": "…" + secret[10:20] + "…",
		"quoted":     fmt.Sprintf("%q", secret),
		"hex spaced": fmt.Sprintf("%x", raw),
	} {
		if leaked(output, secret) == "" {
			t.Errorf("a secret printed as %s was not caught", name)
		}
	}
	if form := leaked("AKIA…WXYZ, account 1111…3333, nothing else", secret); form != "" {
		t.Errorf("a clean output was reported as a leak (%s)", form)
	}
}
