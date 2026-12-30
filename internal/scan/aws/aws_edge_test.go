package aws

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/secret"
	"github.com/Allgoodok/credfall/internal/testhome"
)

// A file that is indented throughout is read, as the AWS CLI reads it.
func TestIndentedFile(t *testing.T) {
	h := testhome.New(t)
	id := testhome.AWSKeyID(t, "AKIA", testhome.AcmeAccount)
	h.Write(".aws/credentials", []byte("[default]\n  aws_access_key_id = "+id+"\n  aws_secret_access_key = "+testhome.AWSSecret(t)+"\n\n\t[tabbed]\n\taws_access_key_id = "+testhome.AWSKeyID(t, "AKIA", testhome.AcmeAccount)+"\n\taws_secret_access_key = "+testhome.AWSSecret(t)+"\n"))
	res, problems := find(t, h, nil)
	if len(res.Credentials) != 2 || len(problems) != 0 {
		t.Fatalf("%d credentials, problems %v", len(res.Credentials), problems)
	}
	if c := byProfile(t, res, "default"); c.KeyID != masked(id) || !c.Usable {
		t.Errorf("default: %+v", c)
	}
}

// One file can be both the config and the credentials file.
func TestOneFileAsConfigAndCredentials(t *testing.T) {
	content := func(t *testing.T) []byte {
		_, pair := keyPair(t, "AKIA")
		return []byte("[work]\n" + pair + "\n[profile admin]\nrole_arn = arn:aws:iam::111122223333:role/Admin\nsource_profile = work\n")
	}
	t.Run("a link", func(t *testing.T) {
		h := testhome.New(t)
		h.Write(".aws/config", content(t))
		h.Symlink("config", ".aws/credentials")
		res, problems := find(t, h, nil)
		if len(res.Credentials) != 1 || len(problems) != 0 {
			t.Fatalf("%d credentials, problems %v", len(res.Credentials), problems)
		}
		if got := roleNames(byProfile(t, res, "work").Roles); got != "111122223333/Admin" {
			t.Errorf("roles: %s", got)
		}
	})
	t.Run("both variables name one file", func(t *testing.T) {
		h := testhome.New(t)
		path := h.Write("aws-all", content(t))
		res, _ := find(t, h, map[string]string{"AWS_CONFIG_FILE": path, "AWS_SHARED_CREDENTIALS_FILE": path})
		if len(res.Credentials) != 1 || roleNames(byProfile(t, res, "work").Roles) != "111122223333/Admin" {
			t.Errorf("credentials: %+v", res.Credentials)
		}
	})
}

// The AWS CLI reads section names the way a shell does, so quotes around a
// profile name are not part of the name.
func TestQuotedProfileNames(t *testing.T) {
	h := testhome.New(t)
	_, pair := keyPair(t, "AKIA")
	h.Write(".aws/config", []byte("[profile 'my base']\n"+pair+"\n[profile \"my admin\"]\nrole_arn = arn:aws:iam::111122223333:role/Admin\nsource_profile = my base\n"))
	res, problems := find(t, h, nil)
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
	c := byProfile(t, res, "my base")
	if got := roleNames(c.Roles); got != "111122223333/Admin" || c.Roles[0].Profile != "my admin" {
		t.Errorf("roles: %s, profile %q", got, c.Roles[0].Profile)
	}
}

// A leading ~ in a path from the environment is the home directory.
func TestTildeInEnvironmentPaths(t *testing.T) {
	h := testhome.New(t)
	_, pair := keyPair(t, "AKIA")
	h.Write("work/creds", []byte("[real]\n"+pair))
	h.Write("work/config", []byte("[profile admin]\nrole_arn = arn:aws:iam::111122223333:role/Admin\nsource_profile = real\n"))
	res, problems := find(t, h, map[string]string{"AWS_SHARED_CREDENTIALS_FILE": "~/work/creds", "AWS_CONFIG_FILE": "~/work/config", "AWS_LOGIN_CACHE_DIRECTORY": "~/work/login"})
	if len(res.Credentials) != 1 || len(problems) != 0 || roleNames(res.Credentials[0].Roles) != "111122223333/Admin" {
		t.Errorf("credentials %+v, problems %v", res.Credentials, problems)
	}
}

// A temporary key is usable if any copy of it has its token.
func TestTokenFoundInAnotherPlace(t *testing.T) {
	h := testhome.New(t)
	id := testhome.AWSKeyID(t, "ASIA", testhome.AcmeAccount)
	sec := testhome.AWSSecret(t)
	h.Write(".aws/credentials", []byte(fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n", id, sec)))

	res, _ := find(t, h, nil)
	if res.Credentials[0].Usable {
		t.Fatalf("a temporary key with no token anywhere is marked usable")
	}
	res, _ = find(t, h, map[string]string{"AWS_ACCESS_KEY_ID": id, "AWS_SECRET_ACCESS_KEY": sec, "AWS_SESSION_TOKEN": testhome.Unique(t, 200)})
	if len(res.Credentials) != 1 || !res.Credentials[0].Usable || res.Credentials[0].Why != "" {
		t.Errorf("the token in the environment was not counted: %+v", res.Credentials)
	}
	// AWS_SECURITY_TOKEN is the older name for the same thing.
	res, _ = find(t, testhome.New(t), map[string]string{"AWS_ACCESS_KEY_ID": id, "AWS_SECRET_ACCESS_KEY": sec, "AWS_SECURITY_TOKEN": testhome.Unique(t, 200)})
	if len(res.Credentials) != 1 || !res.Credentials[0].Usable {
		t.Errorf("AWS_SECURITY_TOKEN was not read: %+v", res.Credentials)
	}
}

// A chain of profiles longer than any real one is cut off and reported, and
// can't stall the scan.
func TestLongChains(t *testing.T) {
	build := func(n int) *testhome.Home {
		h := testhome.New(t)
		_, pair := keyPair(t, "AKIA")
		var b strings.Builder
		b.WriteString("[profile p0]\n" + pair)
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, "[profile p%d]\nrole_arn = arn:aws:iam::111122223333:role/R%d\nsource_profile = p%d\n", i, i, i-1)
		}
		h.Write(".aws/config", []byte(b.String()))
		return h
	}

	res, problems := find(t, build(25), nil)
	roles := byProfile(t, res, "p0").Roles
	if len(roles) != maxChain || roles[len(roles)-1].Name != fmt.Sprintf("R%d", maxChain) {
		t.Errorf("%d roles, the last is %q", len(roles), roles[len(roles)-1].Name)
	}
	if !hasProblem(problems, "more than 20 profiles away from its keys") {
		t.Errorf("problems: %v", problems)
	}

	// The longest chain that fits in 10,000 lines. It takes a tenth of a
	// second. The limit is far above that, because the race detector on a
	// busy machine has taken five seconds: it is there to catch a scan
	// that stalls, which takes minutes.
	start := time.Now()
	find(t, build(3300), nil)
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("a chain of 3,300 profiles took %s", took)
	}
}

// Two sessions with one start address: the first names it, on every run.
func TestSSOSessionNameIsStable(t *testing.T) {
	h := testhome.New(t)
	h.Write(".aws/config", []byte("[sso-session corp]\nsso_start_url = https://acme.awsapps.com/start\n[sso-session corp-admin]\nsso_start_url = https://acme.awsapps.com/start/\n[sso-session third]\nsso_start_url = https://acme.awsapps.com/start#\n"))
	h.Write(".aws/sso/cache/a.json", ssoToken(t, "https://acme.awsapps.com/start", future, false))
	for i := 0; i < 30; i++ {
		if res, _ := find(t, h, nil); len(res.SSO) != 1 || res.SSO[0].Name != "corp" {
			t.Fatalf("run %d: %+v", i, res.SSO)
		}
	}
}

// A refresh token is no use once the client registration beside it expires,
// or without the key it is bound to.
func TestWhatCanBeRenewed(t *testing.T) {
	h := testhome.New(t)
	sso := func(registration string) []byte {
		return []byte(fmt.Sprintf(`{"startUrl":"https://acme.awsapps.com/start","accessToken":%q,"expiresAt":%q,"refreshToken":%q,"clientId":%q,"clientSecret":%q,"registrationExpiresAt":%q}`,
			testhome.Unique(t, 80), past, testhome.Unique(t, 80), testhome.Alnum(t, 20), testhome.Unique(t, 80), registration))
	}
	h.Write(".aws/sso/cache/a-live-registration.json", sso(future))
	h.Write(".aws/sso/cache/b-dead-registration.json", sso(past))
	h.Write(".aws/sso/cache/c-no-registration.json", []byte(fmt.Sprintf(`{"startUrl":"https://acme.awsapps.com/start","accessToken":%q,"expiresAt":%q,"refreshToken":%q}`, testhome.Unique(t, 80), past, testhome.Unique(t, 80))))
	h.Write(".aws/login/cache/"+testhome.LoginCacheName("no key"), []byte(fmt.Sprintf(`{"accessToken":{"accessKeyId":%q,"secretAccessKey":%q,"sessionToken":%q,"expiresAt":%q},"refreshToken":%q}`,
		testhome.AWSKeyID(t, "ASIA", testhome.AcmeAccount), testhome.AWSSecret(t), testhome.Unique(t, 80), past, testhome.Unique(t, 80))))

	res, _ := find(t, h, nil)
	if s := res.SSO[0]; !s.Usable || !s.Renewable || !s.Expired {
		t.Errorf("a live registration: %+v", s)
	}
	for _, s := range res.SSO[1:] {
		if s.Usable || s.Renewable || !s.Expired {
			t.Errorf("no usable registration: %+v", s)
		}
	}
	if c := res.Credentials[0]; c.Usable || c.Renewable || c.Why != "expired" {
		t.Errorf("a refresh token without its key: %+v", c)
	}
}

// A profile, session or role name that is shaped like a secret is never
// kept as a name.
func TestNamesShapedLikeSecretsAreHidden(t *testing.T) {
	h := testhome.New(t)
	token, hexToken := testhome.GitHubToken(t, "ghp_"), testhome.HexToken(t)
	_, pair := keyPair(t, "AKIA")
	h.Write(".aws/credentials", []byte("["+token+"]\n"+pair))
	h.Write(".aws/config", []byte(strings.Join([]string{
		"[sso-session " + hexToken + "]", "sso_start_url = https://acme.awsapps.com/start",
		"[profile " + hexToken + "]", "sso_session = " + hexToken, "sso_account_id = 111122223333", "sso_role_name = " + hexToken,
		"[profile " + token + "-role]", "role_arn = arn:aws:iam::111122223333:role/" + hexToken, "source_profile = " + token,
		"[profile " + token + "-proc]", "credential_process = /bin/true",
		"[profile bad-role-name]", "sso_session = " + hexToken, "sso_account_id = 111122223333", "sso_role_name = not a role name!",
	}, "\n")))
	h.Write(".aws/sso/cache/a.json", ssoToken(t, "https://acme.awsapps.com/start", future, false))
	h.Write(".aws/cli/cache/a.json", []byte(fmt.Sprintf(`{"Credentials":{"AccessKeyId":%q,"SecretAccessKey":%q,"SessionToken":%q,"Expiration":%q},"AssumedRoleUser":{"Arn":"arn:aws:sts::111122223333:assumed-role/%s/s"}}`,
		testhome.AWSKeyID(t, "ASIA", testhome.AcmeAccount), testhome.AWSSecret(t), testhome.Unique(t, 80), future, hexToken)))

	res, _ := find(t, h, nil)
	printed := fmt.Sprintf("%+v", res)
	if strings.Contains(printed, token) || strings.Contains(printed, hexToken) {
		t.Fatalf("a value shaped like a secret was kept as a name")
	}
	if n := strings.Count(printed, secret.HiddenName); n != 7 {
		t.Errorf("%d names were hidden, want 7; the files were not all read:\n%s", n, printed)
	}
	if role := res.Credentials[1].Role; role == nil || role.Name != secret.HiddenName {
		t.Errorf("the role in the cache file: %+v", role)
	}
	// A role name that isn't shaped like one is not kept either.
	if len(res.SSO) != 1 || len(res.SSO[0].Roles) != 1 {
		t.Errorf("sign-ins: %+v", res.SSO)
	}
}

// Smaller points from review.
func TestCacheFileDetails(t *testing.T) {
	h := testhome.New(t)
	// The account stated in the file wins over the one guessed from the key ID.
	h.Write(".aws/cli/cache/a.json", []byte(fmt.Sprintf(`{"Credentials":{"AccessKeyId":%q,"SecretAccessKey":%q,"SessionToken":%q,"Expiration":%q,"AccountId":"777788889999"}}`,
		testhome.AWSKeyID(t, "ASIA", testhome.AcmeAccount), testhome.AWSSecret(t), testhome.Unique(t, 80), future)))
	// Valid JSON of the wrong shape is not called invalid JSON.
	h.Write(".aws/cli/cache/b.json", []byte(`{"Credentials":{"AccessKeyId":12,"SecretAccessKey":"`+testhome.AWSSecret(t)+`"}}`))
	h.Write(".aws/config", []byte("[profile web]\nrole_arn = arn:aws:iam::111122223333:role/Web\nweb_identity_token_file = /var/run/token\n"))

	res, problems := find(t, h, nil)
	if c := res.Credentials[0]; c.Account != "777788889999" || c.AccountGuessed {
		t.Errorf("account %q, guessed %v", c.Account, c.AccountGuessed)
	}
	if !hasProblem(problems, "isn't in the format expected") || hasProblem(problems, "isn't valid JSON") {
		t.Errorf("problems: %v", problems)
	}
	if !hasProblem(problems, "takes its keys from a web identity token file, which isn't read") {
		t.Errorf("problems: %v", problems)
	}
}
