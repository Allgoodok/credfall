package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/testhome"
)

// zebraHome has the word "zebra" in every name a scan can show: profiles,
// roles, sessions, hosts, users, patterns, folders and file names. Its
// account numbers are its own too.
func zebraHome(t *testing.T) (h *testhome.Home, hidden []string) {
	t.Helper()
	const acct1, acct2 = "999000111222", "888000111333"
	h = testhome.New(t)

	base := testhome.AWSKeyID(t, "AKIA", acct1)
	session := testhome.AWSKeyID(t, "ASIA", acct2)
	h.Write(".aws/credentials", []byte(fmt.Sprintf("[zebra-base]\naws_access_key_id = %s\naws_secret_access_key = %s\n", base, testhome.AWSSecret(t))))
	h.Write(".aws/config", []byte(`[profile zebra-role]
role_arn = arn:aws:iam::999000111222:role/ZebraDeploy
source_profile = zebra-base
mfa_serial = arn:aws:iam::999000111222:mfa/zebra-device
[profile zebra-hop]
role_arn = arn:aws:iam::888000111333:role/ZebraAudit
source_profile = zebra-role
[sso-session zebra-corp]
sso_start_url = https://zebra.awsapps.com/start
[profile zebra-sso]
sso_session = zebra-corp
sso_account_id = 888000111333
sso_role_name = ZebraDeveloper
[profile zebra-tool]
credential_process = /usr/local/bin/zebra-keys
`))
	later := time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339)
	h.Write(".aws/sso/cache/zebra-cache.json", []byte(`{"startUrl":"https://zebra.awsapps.com/start","accessToken":"`+testhome.Unique(t, 80)+`","expiresAt":"`+later+`"}`))
	h.Write(".aws/sso/cache/zebra-broken.json", []byte("{not json"))
	h.Write(".aws/cli/cache/zebra-session.json", []byte(`{"Credentials":{"AccessKeyId":"`+session+`","SecretAccessKey":"`+testhome.AWSSecret(t)+`","SessionToken":"`+testhome.Unique(t, 80)+`","Expiration":"`+later+`"},"AssumedRoleUser":{"Arn":"arn:aws:sts::888000111333:assumed-role/ZebraSession/zebra-user"}}`))

	h.Write(".config/gh/hosts.yml", []byte("zebra-ghe.example.com:\n  user: zebra-dev\n  oauth_token: "+testhome.GitHubToken(t, "gho_")+"\ngithub.com:\n  user: zebra-octo\n"))
	h.Write(".git-credentials", []byte("https://zebra-git:"+testhome.GitHubToken(t, "ghp_")+"@github.com\n"))

	main, locked, outside, ca := testhome.Ed25519(t), testhome.RSA(t), testhome.ECDSA(t), testhome.Ed25519(t)
	plain := testhome.Ed25519(t)
	h.Write(".ssh/zebra_key", main.OpenSSH(t))
	h.WriteMode(".ssh/zebra_key-cert.pub", main.Cert(t, ca, []string{"zebra-deploy"}, time.Now().Add(time.Hour)), 0o644)
	h.Write(".ssh/zebra_locked", locked.OpenSSHLocked(t))
	h.WriteMode(".ssh/zebra_locked.pub", locked.PublicLine("zebra@laptop"), 0o644)
	h.Write(".ssh/id_ed25519", plain.OpenSSH(t))
	h.Write("zebra-keys/zebra-elsewhere.pem", outside.OpenSSH(t))
	h.WriteMode(".ssh/zebra-agent.pub", testhome.Ed25519(t).PublicLine("zebra agent"), 0o644)
	h.Write(".ssh/zebra_sk", testhome.Hardware(t).Private)
	h.Write(".ssh/zebra-broken", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot a key\n-----END OPENSSH PRIVATE KEY-----\n"))
	h.Mkdir(".ssh/zebra-sockets")
	h.Write(".ssh/config", []byte(`Host zebra-bastion
  HostName bastion.zebra.example
  User zebra-ops
  IdentityFile ~/.ssh/zebra_key
Host zebra-db
  HostName db.zebra.example
  User zebra-dba
  Port 2200
  ProxyJump zebra-bastion
  IdentityFile ~/zebra-keys/zebra-elsewhere.pem
Host zebra-lost
  ProxyJump zebra-nowhere
  IdentityFile ~/.ssh/zebra_key
  IdentitiesOnly yes
Host zebra-nowhere
  IdentityFile none
Host zebra-agent
  IdentityFile ~/.ssh/zebra-agent.pub
Host *.zebra.example
  IdentityFile ~/.ssh/zebra_locked
Match host zebra-prod
  IdentityFile ~/.ssh/id_ed25519
Host zebra-work.github.com
  HostName github.com
  IdentityFile ~/.ssh/zebra-agent.pub
Host zebra-client.github.com
  HostName git.zebra.example
  IdentityFile ~/.ssh/zebra_key
`))

	hidden = []string{
		"zebra", "9990", "8880", "1222", "1333",
		base[4:8], base[len(base)-4:], session[len(session)-4:],
		main.Fingerprint, locked.Fingerprint, outside.Fingerprint, plain.Fingerprint,
	}
	return h, hidden
}

// --share replaces every real name, in every form of the output, and keeps
// the result the same shape.
func TestShareReplacesEveryName(t *testing.T) {
	h, hidden := zebraHome(t)

	// The test proves nothing unless the names are there to begin with.
	real := mustScan(t, h, "--verbose")
	for _, want := range []string{
		`AWS key AKIA`, `profile "zebra-base"`,
		`can become role ZebraDeploy in account 9990…1222 (configured: profile "zebra-role", ~/.aws/config line 2). MFA is set locally; the role may not enforce it`,
		`can become role ZebraAudit in account 8880…1333 (configured: profile "zebra-hop", ~/.aws/config line 6)`,
		`AWS SSO sign-in "zebra-corp" (zebra.awsapps.com)`, "saved in ~/.aws/sso/cache/zebra-cache.json",
		`opens at least role ZebraDeveloper in account 8880…1333 (configured: profile "zebra-sso", ~/.aws/config line 12)`,
		"is a session of role ZebraSession in account 8880…1333 (configured: ~/.aws/cli/cache/zebra-session.json)",
		`profile "zebra-tool" gets its keys from another program`, "~/.aws/sso/cache/zebra-broken.json: isn't valid JSON",
		"GitHub OAuth token for zebra-ghe.example.com, user zebra-dev", "logs in as GitHub user zebra-dev on zebra-ghe.example.com",
		"GitHub classic personal token for github.com, user zebra-git",
		"GitHub CLI login for github.com, user zebra-octo: token held in the keychain",
		"SSH key ~/.ssh/zebra_key", "has a certificate for users zebra-deploy",
		"opens bastion.zebra.example (alias zebra-bastion) as zebra-ops (configured: ~/.ssh/config line 4)",
		"leads on to db.zebra.example:2200 (alias zebra-db) as zebra-dba, with SSH key ~/zebra-keys/zebra-elsewhere.pem (configured: ~/.ssh/config line 10)",
		"opens db.zebra.example:2200 (alias zebra-db) as zebra-dba through bastion.zebra.example (configured: ~/.ssh/config line 10)",
		"opens zebra-lost through zebra-nowhere (configured: ~/.ssh/config line 13). Not counted: no usable key file on this laptop is set to open zebra-nowhere",
		"opens any host matching *.zebra.example (configured: ~/.ssh/config line 20)",
		"A Match block that was skipped names it (~/.ssh/config line 22)",
		"zebra-agent uses ~/.ssh/zebra-agent.pub, a public key",
		// A name that ends in github.com is the user's own, not GitHub's.
		"github.com (alias zebra-work.github.com) uses ~/.ssh/zebra-agent.pub, a public key",
		"opens git.zebra.example (alias zebra-client.github.com) (configured: ~/.ssh/config line 28)",
		"~/.ssh/zebra_sk: useless without the physical key",
		"~/.ssh/zebra-broken line 1: private key header with no valid key body",
		"~/.ssh/zebra-sockets: a folder",
	} {
		if !strings.Contains(real, want) {
			t.Errorf("the scan with real names lacks %q", want)
		}
	}
	if t.Failed() {
		t.Fatalf("output:\n%s", real)
	}

	shared := mustScan(t, h, "--share", "--verbose")
	for _, args := range [][]string{{"--share"}, {"--share", "--verbose"}, {"--share", "--json"}, {"--share", "--json", "--verbose"}} {
		out := mustScan(t, h, args...)
		for _, name := range hidden {
			if strings.Contains(strings.ToLower(out), strings.ToLower(name)) {
				t.Errorf("%v: %q is in the output", args, name)
			}
		}
		if t.Failed() {
			t.Fatalf("output:\n%s", out)
		}
	}

	// The picture gets its names replaced in the same place, before the
	// data for the page is made, so the real ones are not in what is served.
	pic := browse(t, map[string]string{}, false, "map", "--share", "--no-open", "--home", h.Dir)
	if !strings.Contains(pic.files["/data.json"], `"footer":"credfall, names replaced. `) || !strings.Contains(pic.files["/data.json"], "role-1") {
		t.Errorf("the shared picture doesn't say that names were replaced")
	}
	for _, name := range hidden {
		if strings.Contains(strings.ToLower(pic.all()), strings.ToLower(name)) {
			t.Errorf("map --share: %q is in what was printed or served", name)
		}
	}

	// The same shape: the same lines in the same places, with the same
	// numbers, and one more line that says the names were replaced.
	realLines, sharedLines := strings.Split(real, "\n"), strings.Split(shared, "\n")
	if len(sharedLines) != len(realLines)+1 {
		t.Fatalf("%d lines with real names, %d with --share:\n%s", len(realLines), len(sharedLines), shared)
	}
	if realLines[2] != sharedLines[2] || !strings.Contains(realLines[2], " credentials  →  at least ") {
		t.Errorf("the totals differ:\n%q\n%q", realLines[2], sharedLines[2])
	}
	for i, line := range realLines[:len(realLines)-3] {
		// Each line starts the same way: the same indent and tree lines.
		a := line[:len(line)-len(strings.TrimLeft(line, " │├└─"))]
		b := sharedLines[i][:len(sharedLines[i])-len(strings.TrimLeft(sharedLines[i], " │├└─"))]
		if a != b {
			t.Errorf("line %d has a different place in the tree:\n%q\n%q", i+1, line, sharedLines[i])
		}
	}
	for _, want := range []string{
		`AWS key AKIA…, profile "profile-1"`,
		`can become role role-1 in account 0000…0001 (configured: profile "profile-2", ~/.aws/config line 2). MFA is set locally; the role may not enforce it`,
		`AWS SSO sign-in "session-1" (host-1)`, "saved in ~/.aws/sso/cache/file-",
		"GitHub classic personal token for github.com, user user-",
		"SHA256:(hidden)", "has a certificate for users user-",
		"opens any host matching pattern-1 (configured: ~/.ssh/config line 20)",
		"~/.ssh/folder-1: a folder",
		"Names, paths, account numbers and fingerprints are replaced by placeholders (--share).\nNo connections were made. No key values are shown or saved.\n",
	} {
		if !strings.Contains(shared, want) {
			t.Errorf("the shared output lacks %q", want)
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", shared)
	}
}

// A tie for the best cut is broken by name in the end, and a placeholder
// sorts differently from the name it stands for. The shared result still
// points at the same credential as the real one.
func TestShareKeepsTheBestCut(t *testing.T) {
	h := testhome.New(t)
	h.Write(".git-credentials", []byte("https://zed:"+testhome.GitHubToken(t, "ghp_")+"@github.com\nhttps://amy:"+testhome.GitHubToken(t, "ghp_")+"@github.com\n"))

	best := func(args ...string) (id, label string) {
		var doc struct {
			BestCut struct {
				Credential string `json:"credential"`
			} `json:"best_cut"`
			Nodes []struct {
				ID    string `json:"id"`
				Label string `json:"label"`
			} `json:"nodes"`
		}
		if err := json.Unmarshal([]byte(mustScan(t, h, append(args, "--json")...)), &doc); err != nil {
			t.Fatal(err)
		}
		for _, n := range doc.Nodes {
			if n.ID == doc.BestCut.Credential {
				return n.ID, n.Label
			}
		}
		t.Fatalf("no best cut with %v", args)
		return "", ""
	}
	realID, realLabel := best()
	sharedID, sharedLabel := best("--share")
	if realLabel != "GitHub classic personal token for github.com, user amy" || realID != sharedID {
		t.Errorf("the best cut is %s (%s) with real names and %s (%s) with --share", realID, realLabel, sharedID, sharedLabel)
	}
	// The placeholder of the best cut is not the one that sorts first, so
	// the name alone would have picked the other token.
	if sharedLabel != "GitHub classic personal token for github.com, user user-2" {
		t.Errorf("the shared best cut is %q", sharedLabel)
	}
	text := mustScan(t, h, "--share")
	if !strings.Contains(text, "CUT THIS FIRST\n  GitHub classic personal token for github.com, user user-2. Best cut from what we can see: without it, at least 1 of the 2 things above can't be reached.\n  1 other key protects as many.") {
		t.Errorf("output:\n%s", text)
	}
}
