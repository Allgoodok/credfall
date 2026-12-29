package aws

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/testhome"
)

var now = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

const (
	future = "2027-01-05T10:00:00Z"
	past   = "2026-12-01T10:00:00Z"
)

// find runs the AWS finder over an invented home directory.
func find(t *testing.T, h *testhome.Home, env map[string]string) (Result, []scan.Problem) {
	t.Helper()
	if env == nil {
		env = map[string]string{}
	}
	r := scan.NewReader(scan.Home{Dir: h.Dir, Env: env, Confined: true})
	res := Find(r, now)
	return res, r.Problems()
}

func keyPair(t *testing.T, prefix string) (id, lines string) {
	id = testhome.AWSKeyID(t, prefix, testhome.AcmeAccount)
	return id, fmt.Sprintf("aws_access_key_id = %s\naws_secret_access_key = %s\n", id, testhome.AWSSecret(t))
}

func masked(id string) string { return id[:4] + "…" + id[len(id)-4:] }

// byProfile returns the credential that the named profile holds.
func byProfile(t *testing.T, res Result, name string) Credential {
	t.Helper()
	for _, c := range res.Credentials {
		for _, p := range c.Profiles {
			if p == name {
				return c
			}
		}
	}
	t.Fatalf("no credential for profile %q", name)
	return Credential{}
}

func hasProblem(problems []scan.Problem, text string) bool {
	for _, p := range problems {
		if strings.Contains(p.Reason, text) {
			return true
		}
	}
	return false
}

func roleNames(roles []Role) string {
	var out []string
	for _, r := range roles {
		s := r.Key()
		if r.Via != "" {
			s += " via " + r.Via
		}
		if r.MFA {
			s += " mfa"
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// ~/.aws/credentials: a key ID with its secret is a finding. A key ID alone
// is an identifier, not a secret.
func TestCredentialsFile(t *testing.T) {
	h := testhome.New(t)
	longID, long := keyPair(t, "AKIA")
	tempID, temp := keyPair(t, "ASIA")
	_, noToken := keyPair(t, "ASIA")
	oldID := testhome.OldAWSKeyID(t)
	docsID := "AKIA" + strings.ToUpper(testhome.Alnum(t, 9)) + "EXAMPLE"

	h.Write(".aws/credentials", []byte(strings.Join([]string{
		"[default]", long,
		"[temp]", temp + "aws_session_token = " + testhome.Unique(t, 200),
		"[no-token]", noToken,
		"[id-only]", "aws_access_key_id = " + testhome.AWSKeyID(t, "AKIA", testhome.AcmeAccount),
		"[secret-only]", "aws_secret_access_key = " + testhome.AWSSecret(t),
		"[docs]", "aws_access_key_id = " + docsID, "aws_secret_access_key = " + testhome.Unique(t, 30) + "EXAMPLEKEY",
		"[filler]", "aws_access_key_id = <your key id>", "aws_secret_access_key = changeme",
		"[other-service]", "aws_access_key_id = minio-" + strings.ToLower(testhome.Alnum(t, 12)), "aws_secret_access_key = " + testhome.AWSSecret(t),
		"[old]", "aws_access_key_id = " + oldID, "aws_secret_access_key = " + testhome.AWSSecret(t),
		"[lower]", "AWS_ACCESS_KEY_ID=" + testhome.AWSKeyID(t, "AKIA", testhome.AcmeStagingAccount), "AWS_SECRET_ACCESS_KEY=" + testhome.AWSSecret(t),
	}, "\n")))

	res, problems := find(t, h, nil)
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
	if len(res.Credentials) != 6 {
		t.Fatalf("found %d credentials, want 6", len(res.Credentials))
	}
	if res.Incomplete != 2 {
		t.Errorf("Incomplete = %d, want 2: a key ID alone and a secret alone", res.Incomplete)
	}
	if res.Placeholders != 2 {
		t.Errorf("Placeholders = %d, want 2", res.Placeholders)
	}

	c := byProfile(t, res, "default")
	if c.Kind != LongTerm || !c.Usable || c.Origin != Stored || c.KeyID != masked(longID) {
		t.Errorf("default: %+v", c)
	}
	if c.Account != testhome.AcmeAccount || !c.AccountGuessed {
		t.Errorf("default: account %q guessed=%v", c.Account, c.AccountGuessed)
	}
	if l := c.Locations[0]; !strings.HasSuffix(l.Path, ".aws/credentials") || l.Line != 2 {
		t.Errorf("default: location %+v", l)
	}

	if c := byProfile(t, res, "temp"); c.Kind != Temporary || !c.Usable || c.KeyID != masked(tempID) {
		t.Errorf("temp: %+v", c)
	}
	if c := byProfile(t, res, "no-token"); c.Usable || c.Why != "a temporary key with no session token" {
		t.Errorf("no-token: %+v", c)
	}
	if c := byProfile(t, res, "other-service"); c.Kind != Other || c.KeyID != "" || c.Account != "" || !c.Usable {
		t.Errorf("other-service: %+v", c)
	}
	if c := byProfile(t, res, "old"); c.Kind != LongTerm || c.Account != "" || c.KeyID != masked(oldID) {
		t.Errorf("old: an old-format key ID holds no account: %+v", c)
	}
	if c := byProfile(t, res, "lower"); c.Account != testhome.AcmeStagingAccount {
		t.Errorf("lower: setting names are not case sensitive: %+v", c)
	}
}

// ~/.aws/config can hold keys too, and one key in two places is one credential.
func TestConfigFileCanHoldKeys(t *testing.T) {
	h := testhome.New(t)
	_, pair := keyPair(t, "AKIA")
	_, other := keyPair(t, "AKIA")
	h.Write(".aws/config", []byte("[profile work]\nregion = eu-west-1\n"+pair+"\n[default]\n"+other+"\n[not-a-profile]\n"+other))
	h.Write(".aws/credentials", []byte("[work]\n"+pair+"\n[copy]\n"+pair))

	res, _ := find(t, h, nil)
	if len(res.Credentials) != 2 {
		t.Fatalf("found %d credentials, want 2", len(res.Credentials))
	}
	c := byProfile(t, res, "work")
	if strings.Join(c.Profiles, ",") != "work,copy" || len(c.Locations) != 3 {
		t.Errorf("work: profiles %v, %d locations", c.Profiles, len(c.Locations))
	}
	if l := c.Locations[0]; !strings.HasSuffix(l.Path, ".aws/config") || l.Line != 3 {
		t.Errorf("work: first location %+v", l)
	}
	if c := byProfile(t, res, "default"); len(c.Locations) != 1 {
		t.Errorf("default: a section of the config file that isn't a profile was read: %+v", c.Locations)
	}
}

// AWS_SHARED_CREDENTIALS_FILE and AWS_CONFIG_FILE change where the files are.
func TestEnvironmentChangesThePaths(t *testing.T) {
	h := testhome.New(t)
	_, decoy := keyPair(t, "AKIA")
	h.Write(".aws/credentials", []byte("[decoy]\n"+decoy))
	h.Write(".aws/config", []byte("[profile decoy-role]\nrole_arn = arn:aws:iam::111122223333:role/Decoy\nsource_profile = decoy\n"))

	_, pair := keyPair(t, "AKIA")
	creds := h.Write("work/creds", []byte("[real]\n"+pair))
	config := h.Write("work/config", []byte("[profile admin]\nrole_arn = arn:aws:iam::111122223333:role/Admin\nsource_profile = real\n"))

	res, problems := find(t, h, map[string]string{"AWS_SHARED_CREDENTIALS_FILE": creds, "AWS_CONFIG_FILE": config})
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
	if len(res.Credentials) != 1 {
		t.Fatalf("found %d credentials, want 1", len(res.Credentials))
	}
	c := byProfile(t, res, "real")
	if c.Locations[0].Path != creds || roleNames(c.Roles) != "111122223333/Admin" {
		t.Errorf("real: %+v roles %s", c.Locations, roleNames(c.Roles))
	}
}

// Keys in the environment.
func TestEnvironmentKeys(t *testing.T) {
	h := testhome.New(t)
	id, pair := keyPair(t, "AKIA")
	h.Write(".aws/credentials", []byte("[default]\n"+pair))
	tempID := testhome.AWSKeyID(t, "ASIA", testhome.AcmeStagingAccount)

	// The same key as in the file: one credential, two places.
	secretValue := strings.TrimSpace(strings.SplitN(strings.Split(pair, "\n")[1], "=", 2)[1])
	res, _ := find(t, h, map[string]string{"AWS_ACCESS_KEY_ID": id, "AWS_SECRET_ACCESS_KEY": secretValue})
	if len(res.Credentials) != 1 || len(res.Credentials[0].Locations) != 2 || res.Credentials[0].Locations[1].Env != "AWS_ACCESS_KEY_ID" {
		t.Errorf("same key in file and environment: %+v", res.Credentials)
	}

	// A temporary key with its token.
	res, _ = find(t, h, map[string]string{"AWS_ACCESS_KEY_ID": tempID, "AWS_SECRET_ACCESS_KEY": testhome.AWSSecret(t), "AWS_SESSION_TOKEN": testhome.Unique(t, 300)})
	if len(res.Credentials) != 2 {
		t.Fatalf("found %d credentials, want 2", len(res.Credentials))
	}
	if c := res.Credentials[1]; c.Origin != Environment || c.Kind != Temporary || !c.Usable || c.Account != testhome.AcmeStagingAccount {
		t.Errorf("environment key: %+v", c)
	}

	// Without its token it can't work.
	res, _ = find(t, h, map[string]string{"AWS_ACCESS_KEY_ID": tempID, "AWS_SECRET_ACCESS_KEY": testhome.AWSSecret(t)})
	if c := res.Credentials[1]; c.Usable {
		t.Errorf("a temporary key with no token is marked usable")
	}

	// A key ID alone is not a finding.
	res, _ = find(t, h, map[string]string{"AWS_ACCESS_KEY_ID": tempID})
	if len(res.Credentials) != 1 || res.Incomplete != 1 {
		t.Errorf("a key ID alone in the environment: %d credentials, %d incomplete", len(res.Credentials), res.Incomplete)
	}
}

// Role chains three deep, a loop between two profiles, and the other ways a
// profile can name a role.
func TestRoleChains(t *testing.T) {
	h := testhome.New(t)
	_, base := keyPair(t, "AKIA")
	_, self := keyPair(t, "AKIA")
	_, envPair := keyPair(t, "AKIA")
	h.Write(".aws/credentials", []byte("[base]\n"+base+"\n[self]\n"+self))
	h.Write(".aws/config", []byte(`[profile one]
role_arn = arn:aws:iam::111122223333:role/One
source_profile = base

[profile two]
role_arn = arn:aws:iam::444455556666:role/path/Two
source_profile = one
mfa_serial = arn:aws:iam::111122223333:mfa/dev

[profile three]
source_profile = two
role_arn = arn:aws:iam::777788889999:role/Three

[profile one-again]
role_arn = arn:aws:iam::111122223333:role/One
source_profile = base

[profile loop-a]
role_arn = arn:aws:iam::111122223333:role/LoopA
source_profile = loop-b

[profile loop-b]
role_arn = arn:aws:iam::111122223333:role/LoopB
source_profile = loop-a

[profile self]
role_arn = arn:aws:iam::111122223333:role/Self
source_profile = self

[profile from-env]
role_arn = arn:aws:iam::111122223333:role/FromEnv
credential_source = Environment

[profile from-machine]
role_arn = arn:aws:iam::111122223333:role/FromMachine
credential_source = Ec2InstanceMetadata

[profile no-source]
role_arn = arn:aws:iam::111122223333:role/NoSource

[profile missing]
role_arn = arn:aws:iam::111122223333:role/Missing
source_profile = nowhere

[profile not-a-role]
role_arn = arn:aws:iam::111122223333:user/someone
source_profile = base
`))
	lines := strings.Split(envPair, "\n")
	env := map[string]string{
		"AWS_ACCESS_KEY_ID":     strings.TrimSpace(strings.SplitN(lines[0], "=", 2)[1]),
		"AWS_SECRET_ACCESS_KEY": strings.TrimSpace(strings.SplitN(lines[1], "=", 2)[1]),
	}
	res, problems := find(t, h, env)

	got := roleNames(byProfile(t, res, "base").Roles)
	want := "111122223333/One; 444455556666/Two via 111122223333/One mfa; 777788889999/Three via 444455556666/Two"
	if got != want {
		t.Errorf("chain from base:\n got %s\nwant %s", got, want)
	}
	if got := roleNames(byProfile(t, res, "self").Roles); got != "111122223333/Self" {
		t.Errorf("a profile that names itself as its source: %s", got)
	}
	var envCred Credential
	for _, c := range res.Credentials {
		if c.Origin == Environment {
			envCred = c
		}
	}
	if got := roleNames(envCred.Roles); got != "111122223333/FromEnv" {
		t.Errorf("credential_source = Environment: %s", got)
	}

	for _, text := range []string{
		"leads back to itself through source_profile",
		"takes its keys from a cloud machine",
		"names a role but nothing to become it with",
		"names a source profile that doesn't exist",
		"has a role_arn that isn't a role",
	} {
		if !hasProblem(problems, text) {
			t.Errorf("no problem recorded that says %q", text)
		}
	}
	// Two for the loop, one each for the other four.
	if len(problems) != 6 {
		t.Errorf("%d problems, want 6: %v", len(problems), problems)
	}
	for _, c := range res.Credentials {
		for _, r := range c.Roles {
			if strings.HasPrefix(r.Name, "Loop") {
				t.Errorf("a role was drawn from a loop: %s", r.Name)
			}
		}
	}
	// The location is the role_arn line of the profile that names the role.
	if r := byProfile(t, res, "base").Roles[2]; r.Profile != "three" || r.Line != 12 {
		t.Errorf("role Three: profile %q line %d", r.Profile, r.Line)
	}
}

// credential_process is never run, and its command line is never kept as text.
func TestCredentialProcessIsNeverRun(t *testing.T) {
	h := testhome.New(t)
	marker := h.Path("it-ran")
	h.Write(".aws/config", []byte(fmt.Sprintf(`[profile vault]
credential_process = /bin/sh -c "touch %s" --password %s

[profile uses-vault]
role_arn = arn:aws:iam::111122223333:role/Ops
source_profile = vault
`, marker, testhome.Unique(t, 24))))

	res, problems := find(t, h, nil)
	if _, err := os.Lstat(marker); err == nil {
		t.Fatal("credential_process was run")
	}
	if len(res.Credentials) != 0 {
		t.Errorf("found %d credentials, want none", len(res.Credentials))
	}
	if len(res.Processes) != 1 || res.Processes[0].Profile != "vault" || res.Processes[0].Line != 2 {
		t.Errorf("processes: %+v", res.Processes)
	}
	if !hasProblem(problems, "takes its keys from another program, which is never run") {
		t.Errorf("problems: %v", problems)
	}
}

func ssoToken(t *testing.T, start, expires string, refresh bool) []byte {
	doc := map[string]string{"accessToken": testhome.Unique(t, 400), "expiresAt": expires, "region": "eu-west-1"}
	if start != "" {
		doc["startUrl"] = start
	}
	if refresh {
		doc["refreshToken"] = testhome.Unique(t, 300)
		doc["clientId"] = testhome.Alnum(t, 20)
		doc["clientSecret"] = testhome.Unique(t, 300)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

const ssoConfig = `[sso-session corp]
sso_start_url = https://acme.awsapps.com/start
sso_region = eu-west-1

[profile dev]
sso_session = corp
sso_account_id = 111122223333
sso_role_name = Developer

[profile audit]
sso_session = corp
sso_account_id = 444455556666
sso_role_name = ReadOnly

[profile legacy]
sso_start_url = https://old.awsapps.com/start#/
sso_region = eu-west-1
sso_account_id = 111122223333
sso_role_name = PowerUser

[profile ops]
role_arn = arn:aws:iam::777788889999:role/Ops
source_profile = dev
`

// ~/.aws/sso/cache: a valid sign-in opens at least the accounts and roles
// the config lists for it. An expired one opens nothing.
func TestSSOCache(t *testing.T) {
	h := testhome.New(t)
	h.Write(".aws/config", []byte(ssoConfig))
	h.Write(".aws/sso/cache/a-valid.json", ssoToken(t, "https://acme.awsapps.com/start", future, true))
	h.Write(".aws/sso/cache/b-expired.json", ssoToken(t, "https://old.awsapps.com/start", "2026-12-01T10:00:00UTC", false))
	h.Write(".aws/sso/cache/c-renewable.json", ssoToken(t, "https://third.awsapps.com/start", past, true))
	h.Write(".aws/sso/cache/d-broken.json", []byte(`{"accessToken": "`+testhome.Unique(t, 40)))
	// The file that registers the CLI as a client holds no sign-in.
	h.Write(".aws/sso/cache/botocore-client-id-eu-west-1.json", []byte(`{"clientId":"abc","clientSecret":"`+testhome.Unique(t, 60)+`","expiresAt":"`+future+`"}`))
	h.Write(".aws/sso/cache/notes.txt", []byte("not a cache file"))

	res, problems := find(t, h, nil)
	if len(res.SSO) != 3 {
		t.Fatalf("found %d sign-ins, want 3", len(res.SSO))
	}

	valid := res.SSO[0]
	if !valid.Usable || !valid.Renewable || valid.Name != "corp" || valid.Host != "acme.awsapps.com" {
		t.Errorf("valid sign-in: %+v", valid)
	}
	var roles []string
	for _, r := range valid.Roles {
		roles = append(roles, r.Account+"/"+r.Name+" "+r.Profile)
	}
	if got := strings.Join(roles, "; "); got != "111122223333/Developer dev; 444455556666/ReadOnly audit" {
		t.Errorf("valid sign-in opens %s", got)
	}
	if got := roleNames(valid.Chain); got != "777788889999/Ops via 111122223333/Developer" {
		t.Errorf("roles reached through the sign-in: %s", got)
	}

	expired := res.SSO[1]
	if expired.Usable || expired.Renewable || expired.Host != "old.awsapps.com" || len(expired.Roles) != 1 {
		t.Errorf("expired sign-in: %+v", expired)
	}
	// An expired access token with a refresh token and a client registration
	// beside it is renewed by the AWS tools without the user. It counts.
	if renewable := res.SSO[2]; !renewable.Usable || !renewable.Expired || !renewable.Renewable || len(renewable.Roles) != 0 {
		t.Errorf("expired sign-in with a refresh token: %+v", renewable)
	}
	if len(problems) != 1 || !strings.HasSuffix(problems[0].Path, "d-broken.json") || problems[0].Reason != "isn't valid JSON" {
		t.Errorf("problems: %v", problems)
	}
	if len(res.Credentials) != 0 {
		t.Errorf("an SSO sign-in was listed as an access key")
	}
}

// A cache file that doesn't state its start address is matched by its name.
func TestSSOCacheMatchedByFileName(t *testing.T) {
	h := testhome.New(t)
	h.Write(".aws/config", []byte(ssoConfig))
	sum := sha1.Sum([]byte("corp"))
	h.Write(".aws/sso/cache/"+hex.EncodeToString(sum[:])+".json", ssoToken(t, "", future, false))

	res, _ := find(t, h, nil)
	if len(res.SSO) != 1 || res.SSO[0].Name != "corp" || len(res.SSO[0].Roles) != 2 || res.SSO[0].Host != "acme.awsapps.com" {
		t.Errorf("sign-ins: %+v", res.SSO)
	}
}

// ~/.aws/cli/cache: temporary keys the AWS CLI saved after becoming a role.
func TestCLICache(t *testing.T) {
	h := testhome.New(t)
	entry := func(expires, arn string) []byte {
		return []byte(fmt.Sprintf(`{"Credentials":{"AccessKeyId":%q,"SecretAccessKey":%q,"SessionToken":%q,"Expiration":%q},"AssumedRoleUser":{"AssumedRoleId":"AROAEXAMPLEID:session","Arn":%q}}`,
			testhome.AWSKeyID(t, "ASIA", testhome.AcmeStagingAccount), testhome.AWSSecret(t), testhome.Unique(t, 500), expires, arn))
	}
	h.Write(".aws/cli/cache/a-live.json", entry(future, "arn:aws:sts::111122223333:assumed-role/Deploy/botocore-session-1"))
	h.Write(".aws/cli/cache/b-expired.json", entry(past, "arn:aws:sts::111122223333:assumed-role/Deploy/botocore-session-2"))
	h.Write(".aws/cli/cache/c-broken.json", []byte(`{"Credentials":{"SecretAccessKey":"`+testhome.AWSSecret(t)))
	h.Write(".aws/cli/cache/d-empty.json", []byte(`{}`))

	res, problems := find(t, h, nil)
	if len(res.Credentials) != 2 {
		t.Fatalf("found %d credentials, want 2", len(res.Credentials))
	}
	live := res.Credentials[0]
	if live.Origin != RoleCache || !live.Usable || live.Kind != Temporary || !live.Expires.Equal(time.Date(2027, 1, 5, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("live key: %+v", live)
	}
	// The file states the account, so it is not a guess, and it wins over
	// the account worked out from the key ID.
	if live.Account != "111122223333" || live.AccountGuessed || live.Role == nil || live.Role.Name != "Deploy" {
		t.Errorf("live key: account %q guessed=%v role %+v", live.Account, live.AccountGuessed, live.Role)
	}
	if expired := res.Credentials[1]; expired.Usable || expired.Why != "expired" {
		t.Errorf("expired key: %+v", expired)
	}
	if len(problems) != 1 || !strings.HasSuffix(problems[0].Path, "c-broken.json") {
		t.Errorf("problems: %v", problems)
	}
	if res.Incomplete != 1 {
		t.Errorf("Incomplete = %d, want 1 for the empty file", res.Incomplete)
	}
}

// ~/.aws/login/cache: keys saved by "aws login". The path and format were
// read from the botocore source, 29 December 2026.
func TestLoginCache(t *testing.T) {
	const session = "arn:aws:iam::111122223333:user/dev"
	entry := func(t *testing.T, expires string) []byte {
		doc := map[string]any{
			"accessToken": map[string]string{
				"accessKeyId":     testhome.AWSKeyID(t, "ASIA", testhome.AcmeStagingAccount),
				"secretAccessKey": testhome.AWSSecret(t),
				"sessionToken":    testhome.Unique(t, 500),
				"accountId":       "111122223333",
				"expiresAt":       expires,
			},
			"tokenType":    "aws_sigv4",
			"clientId":     "arn:aws:signin:::devtools/same-device",
			"refreshToken": testhome.Unique(t, 300),
			"idToken":      testhome.Unique(t, 300),
			"dpopKey":      string(testhome.ECDSA(t).LegacyPEM(t)),
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	config := "[profile me]\nlogin_session = " + session + "\nregion = eu-west-1\n\n[profile admin]\nrole_arn = arn:aws:iam::111122223333:role/Admin\nsource_profile = me\n"

	t.Run("standard place", func(t *testing.T) {
		h := testhome.New(t)
		h.Write(".aws/config", []byte(config))
		h.Write(".aws/login/cache/"+testhome.LoginCacheName(session), entry(t, future))
		h.Write(".aws/login/cache/"+testhome.LoginCacheName("someone else"), entry(t, past))

		res, problems := find(t, h, nil)
		if len(problems) != 0 {
			t.Errorf("problems: %v", problems)
		}
		if len(res.Credentials) != 2 {
			t.Fatalf("found %d credentials, want 2", len(res.Credentials))
		}
		c := byProfile(t, res, "me")
		if c.Origin != LoginCache || !c.Usable || !c.Renewable || c.Account != "111122223333" || c.AccountGuessed {
			t.Errorf("login key: %+v", c)
		}
		if got := roleNames(c.Roles); got != "111122223333/Admin" {
			t.Errorf("a role that uses the login as its source: %s", got)
		}
		// Expired keys with a refresh token and its bound key beside them
		// are renewed by the AWS tools without the user. They count.
		for _, other := range res.Credentials {
			if len(other.Profiles) == 0 && (!other.Usable || !other.Expired || !other.Renewable) {
				t.Errorf("expired login key: %+v", other)
			}
		}
	})

	t.Run("AWS_LOGIN_CACHE_DIRECTORY", func(t *testing.T) {
		h := testhome.New(t)
		h.Write(".aws/config", []byte(config))
		h.Write(".aws/login/cache/"+testhome.LoginCacheName("decoy"), entry(t, future))
		dir := h.Mkdir("elsewhere")
		h.Write("elsewhere/"+testhome.LoginCacheName(session), entry(t, future))

		res, _ := find(t, h, map[string]string{"AWS_LOGIN_CACHE_DIRECTORY": dir})
		if len(res.Credentials) != 1 || len(res.Credentials[0].Profiles) != 1 {
			t.Errorf("credentials: %+v", res.Credentials)
		}
	})
}

// The account number is worked out from the key ID. The first value is the
// published one from the research this method comes from.
func TestAccountFromKeyID(t *testing.T) {
	if got, ok := AccountFromKeyID("ASIA" + "QNZGKIQY56JQ7WML"); !ok || got != "029608264753" {
		t.Errorf("published test value gives %q, %v", got, ok)
	}
	for _, account := range []string{"111122223333", "000000000001", "999999999999"} {
		if got, ok := AccountFromKeyID(testhome.AWSKeyID(t, "AKIA", account)); !ok || got != account {
			t.Errorf("account %s decoded as %q, %v", account, got, ok)
		}
	}
	if got, ok := AccountFromKeyID(testhome.OldAWSKeyID(t)); ok {
		t.Errorf("an old-format key ID gave account %q", got)
	}
	for _, bad := range []string{"", "AKIA", "AKIA" + strings.Repeat("0", 16), "akia" + strings.Repeat("a", 16), "AROA" + strings.Repeat("A", 16)} {
		if got, ok := AccountFromKeyID(bad); ok {
			t.Errorf("%q gave account %q", bad, got)
		}
	}
}

// A file that isn't valid still leaves results for the lines that are.
func TestBrokenFiles(t *testing.T) {
	h := testhome.New(t)
	_, pair := keyPair(t, "AKIA")
	h.Write(".aws/credentials", []byte("aws_secret_access_key = "+testhome.AWSSecret(t)+"\n[broken\n"+testhome.AWSSecret(t)+"\n[good]\n"+pair+"\x00\xff\n[good]\nregion\n"))
	res, problems := find(t, h, nil)
	if len(res.Credentials) != 1 || len(res.Credentials[0].Profiles) != 1 {
		t.Fatalf("credentials: %+v", res.Credentials)
	}
	if len(problems) != 5 {
		t.Errorf("%d problems, want 5: %v", len(problems), problems)
	}
	for _, p := range problems {
		if p.Reason != "not a valid setting" || p.Line == 0 {
			t.Errorf("problem: %+v", p)
		}
	}
}
