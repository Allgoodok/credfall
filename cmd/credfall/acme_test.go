package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Allgoodok/credfall/internal/testhome"
)

// acmeText is the whole result for Acme's invented home directory, worked
// out by hand from section 14 of the handover:
//
//   - 4 credentials: the "ci" key, the GitHub token and two SSH keys.
//   - 12 things: three roles, an unknown behind each role, behind the "ci"
//     identity and behind the GitHub user, and four servers.
//   - 4 lead further: the three roles and the bastion.
//   - The best cut is the "ci" key: without it 7 things can't be reached,
//     against 3 for the SSH key with no passphrase.
//
// KEYID and the two fingerprints are made when the test runs.
const acmeText = `If someone got into this laptop:

  4 credentials  →  at least 12 things they open  →  4 lead further

AWS

  AWS key KEYID, profile "ci"
     long-term key in ~/.aws/credentials line 2
     └─ logs in to account 1111…3333 (guessed: worked out from the key ID)
        ├─ can become role Deploy in account 1111…3333 (configured: profile "deploy", ~/.aws/config line 5)
        │  └─ ?  what it opens: unknown offline
        ├─ can become role StagingAdmin in account 4444…6666 (configured: profile "staging", ~/.aws/config line 9)
        │  └─ ?  what it opens: unknown offline
        ├─ can become role LogReader in account 1111…3333 (configured: profile "logs", ~/.aws/config line 13)
        │  └─ ?  what it opens: unknown offline
        └─ ?  what else it opens: unknown offline

GITHUB

  GitHub classic personal token for github.com, user acme-dev
     in ~/.config/gh/hosts.yml line 3
     long-lived
     └─ logs in as GitHub user acme-dev (configured: ~/.config/gh/hosts.yml line 3)
        └─ ?  what it opens: unknown offline

SSH

  SSH key ~/.ssh/build_key
     ssh-rsa, locked with a passphrase, LOCKED
     └─ opens build.example.com (alias build) as ci (configured: ~/.ssh/config line 15)

  SSH key ~/.ssh/id_ed25519
     ssh-ed25519, no passphrase, UNLOCKED
     └─ opens bastion.example.com (alias bastion) as ops (configured: ~/.ssh/config line 4)
        ├─ opens db-1.example.com (alias db-1) as ops through bastion.example.com (configured: ~/.ssh/config line 10)
        └─ opens db-2.example.com (alias db-2) as ops through bastion.example.com (configured: ~/.ssh/config line 10)

CUT THIS FIRST
  AWS key KEYID, profile "ci". Best cut from what we can see: without it, at least 7 of the 12 things above can't be reached.
  Better: replace it with a sign-in that expires, such as IAM Identity Center (AWS SSO). Then revoke the old key by making it inactive in IAM, which can be undone if something still uses it.

UNKNOWN REACH
  1 key has unknown reach and may matter more than this shows: GitHub classic personal token for github.com, user acme-dev.

Checked: ~/.aws/config, ~/.aws/credentials, ~/.config/gh/hosts.yml, ~/.ssh
Not on this machine: ~/.aws/cli/cache, ~/.aws/login/cache, ~/.aws/sso/cache, ~/.git-credentials, ~/.config/git/credentials, ~/.netrc
No connections were made. No key values are shown or saved.
`

// acmeShared is the same result with --share: the same shape and the same
// numbers, and no name from the home directory.
const acmeShared = `If someone got into this laptop:

  4 credentials  →  at least 12 things they open  →  4 lead further

AWS

  AWS key AKIA…, profile "profile-1"
     long-term key in ~/.aws/credentials line 2
     └─ logs in to account 0000…0001 (guessed: worked out from the key ID)
        ├─ can become role role-1 in account 0000…0001 (configured: profile "profile-2", ~/.aws/config line 5)
        │  └─ ?  what it opens: unknown offline
        ├─ can become role role-2 in account 0000…0002 (configured: profile "profile-3", ~/.aws/config line 9)
        │  └─ ?  what it opens: unknown offline
        ├─ can become role role-3 in account 0000…0001 (configured: profile "profile-4", ~/.aws/config line 13)
        │  └─ ?  what it opens: unknown offline
        └─ ?  what else it opens: unknown offline

GITHUB

  GitHub classic personal token for github.com, user user-1
     in ~/.config/gh/hosts.yml line 3
     long-lived
     └─ logs in as GitHub user user-1 (configured: ~/.config/gh/hosts.yml line 3)
        └─ ?  what it opens: unknown offline

SSH

  SSH key ~/.ssh/file-1
     ssh-rsa, locked with a passphrase, SHA256:(hidden)
     └─ opens host-8 (alias host-7) as user-3 (configured: ~/.ssh/config line 15)

  SSH key ~/.ssh/id_ed25519
     ssh-ed25519, no passphrase, SHA256:(hidden)
     └─ opens host-2 (alias host-1) as user-2 (configured: ~/.ssh/config line 4)
        ├─ opens host-4 (alias host-3) as user-2 through host-2 (configured: ~/.ssh/config line 10)
        └─ opens host-6 (alias host-5) as user-2 through host-2 (configured: ~/.ssh/config line 10)

CUT THIS FIRST
  AWS key AKIA…, profile "profile-1". Best cut from what we can see: without it, at least 7 of the 12 things above can't be reached.
  Better: replace it with a sign-in that expires, such as IAM Identity Center (AWS SSO). Then revoke the old key by making it inactive in IAM, which can be undone if something still uses it.

UNKNOWN REACH
  1 key has unknown reach and may matter more than this shows: GitHub classic personal token for github.com, user user-1.

Checked: ~/.aws/config, ~/.aws/credentials, ~/.config/gh/hosts.yml, ~/.ssh
Not on this machine: ~/.aws/cli/cache, ~/.aws/login/cache, ~/.aws/sso/cache, ~/.git-credentials, ~/.config/git/credentials, ~/.netrc
Names, paths, account numbers and fingerprints are replaced by placeholders (--share).
No connections were made. No key values are shown or saved.
`

func diff(t *testing.T, got, want string) {
	t.Helper()
	if got == want {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := 0; i < len(g) || i < len(w); i++ {
		var a, b string
		if i < len(g) {
			a = g[i]
		}
		if i < len(w) {
			b = w[i]
		}
		if a != b {
			t.Errorf("line %d:\n got %q\nwant %q", i+1, a, b)
		}
	}
	t.Logf("output:\n%s", got)
}

// M3 is done when a scan of Acme gives the chain and the cut worked out by
// hand. The whole result is compared, so nothing else can creep in.
func TestScanOfAcme(t *testing.T) {
	a := testhome.NewAcme(t)
	masked := a.KeyID[:4] + "…" + a.KeyID[len(a.KeyID)-4:]
	want := strings.NewReplacer("KEYID", masked, "UNLOCKED", a.Unlocked.Fingerprint, "LOCKED", a.Locked.Fingerprint).Replace(acmeText)
	diff(t, mustScan(t, a.Home), want)

	// --verbose adds what was ignored, and changes nothing else.
	verbose := strings.Replace(want, "\nChecked: ", "\nIgnored 6 public keys (harmless on their own).\nknown_hosts lists 2 server keys. It shows where this laptop connected, not which key opens what.\nChecked: ", 1)
	diff(t, mustScan(t, a.Home, "--verbose"), verbose)
}

// --share keeps the shape and the numbers and drops every name.
func TestScanOfAcmeShared(t *testing.T) {
	a := testhome.NewAcme(t)
	out := mustScan(t, a.Home, "--share")
	diff(t, out, acmeShared)

	for _, name := range []string{
		"ci", "deploy", "staging", "Deploy", "StagingAdmin", "LogReader", "1111", "3333", "4444", "6666",
		"acme", "bastion", "db-1", "db-2", "build", "example.com", "ops",
		a.KeyID[4:8], a.KeyID[len(a.KeyID)-4:], a.Unlocked.Fingerprint, a.Locked.Fingerprint,
	} {
		for _, args := range [][]string{{"--share"}, {"--share", "--verbose"}, {"--share", "--json"}} {
			if out := mustScan(t, a.Home, args...); strings.Contains(out, name) {
				t.Errorf("%v: the name %q is in the output", args, name)
			}
		}
	}
}

// --json gives the same graph and the same cut for a program to read.
func TestScanOfAcmeJSON(t *testing.T) {
	a := testhome.NewAcme(t)
	out := mustScan(t, a.Home, "--json")
	var got struct {
		Format  int
		Summary struct {
			Credentials int
			Things      int
			AtLeast     bool `json:"at_least"`
			LeadFurther int  `json:"lead_further"`
			Cuts        []struct {
				Credential  string
				Opens       int
				Protects    int
				AtLeast     bool `json:"at_least"`
				Redundant   bool
				UnknownOnly bool `json:"unknown_only"`
			}
		}
		BestCut *struct {
			Credential string
			Label      string
			Protects   int
			AtLeast    bool `json:"at_least"`
			Of         int
			Advice     string
		} `json:"best_cut"`
		Nodes []struct {
			ID, Type, Label, Group string
			Locked                 bool
			Details                []struct{ Text string }
		}
		Edges []struct {
			From, To, Kind, Confidence, Label string
			Source                            struct {
				Path string
				Line int
				Note string
			}
			Conditions []string
			Needs      []string
		}
		Unreached    []string
		NotUsable    []string `json:"not_usable"`
		CouldntCheck []string `json:"couldnt_check"`
		Checked      []string
		Shared       bool `json:"names_replaced"`
		Note         string
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("the output is not JSON: %v\n%s", err, out)
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("the output doesn't have the expected shape: %v\n%s", err, out)
	}
	// Empty lists are written as [], never as null.
	for _, key := range []string{"unreached", "not_usable", "couldnt_check", "hardware_keys", "private_half_held_elsewhere", "ignored", "checked", "not_on_this_machine"} {
		if v := string(raw[key]); v == "" || v == "null" {
			t.Errorf("%s is %q", key, v)
		}
	}

	s := got.Summary
	if got.Format != 1 || s.Credentials != 4 || s.Things != 12 || !s.AtLeast || s.LeadFurther != 4 || len(s.Cuts) != 4 {
		t.Errorf("summary: %+v", s)
	}
	if b := got.BestCut; b == nil || b.Protects != 7 || b.Of != 12 || !b.AtLeast || !strings.HasPrefix(b.Label, "AWS key AKIA…") || !strings.HasPrefix(b.Advice, "Better: replace it with a sign-in that expires") {
		t.Errorf("best cut: %+v", got.BestCut)
	}
	// The "ci" key protects 7, the token 1, the locked key 1 and the
	// unlocked key 3.
	protects := map[string]int{}
	labels := map[string]string{}
	types := map[string]int{}
	for _, n := range got.Nodes {
		labels[n.ID] = n.Label
		types[n.Type]++
	}
	for _, c := range s.Cuts {
		protects[labels[c.Credential]] = c.Protects
		if c.Redundant {
			t.Errorf("%s is called redundant", labels[c.Credential])
		}
		if c.UnknownOnly != strings.HasPrefix(labels[c.Credential], "GitHub") {
			t.Errorf("%s: unknown only is %v", labels[c.Credential], c.UnknownOnly)
		}
	}
	for label, want := range map[string]int{
		"GitHub classic personal token for github.com, user acme-dev": 1,
		"SSH key ~/.ssh/build_key":                                    1,
		"SSH key ~/.ssh/id_ed25519":                                   3,
		got.BestCut.Label:                                             7,
	} {
		if protects[label] != want {
			t.Errorf("%s protects %d, want %d", label, protects[label], want)
		}
	}
	// One laptop, 4 credentials, 2 identities, 3 roles, 4 hosts, 5 unknowns.
	for typ, want := range map[string]int{"machine": 1, "credential": 4, "identity": 2, "role": 3, "host": 4, "unknown": 5} {
		if types[typ] != want {
			t.Errorf("%d nodes of type %s, want %d", types[typ], typ, want)
		}
	}
	if len(got.Nodes) != 19 {
		t.Errorf("%d nodes, want 19", len(got.Nodes))
	}
	// 4 holds, 2 logs_in_as, 3 can_become, 5 to an unknown and 4 to a
	// host, and 2 from the bastion to the hosts behind it.
	kinds := map[string]int{}
	jumps := 0
	for _, e := range got.Edges {
		kinds[e.Kind]++
		if e.Kind == "can_open" && len(e.Needs) == 1 && strings.HasPrefix(labels[e.Needs[0]], "bastion.example.com") {
			jumps++
		}
		if _, ok := labels[e.From]; !ok {
			t.Errorf("an edge starts at %q, which is no node", e.From)
		}
		if _, ok := labels[e.To]; !ok {
			t.Errorf("an edge ends at %q, which is no node", e.To)
		}
	}
	for kind, want := range map[string]int{"holds": 4, "logs_in_as": 2, "can_become": 3, "can_open": 9, "leads_through": 2} {
		if kinds[kind] != want {
			t.Errorf("%d edges of kind %s, want %d", kinds[kind], kind, want)
		}
	}
	if jumps != 2 {
		t.Errorf("%d hosts need the bastion, want 2", jumps)
	}
	if len(got.Unreached) != 0 || len(got.NotUsable) != 0 || len(got.CouldntCheck) != 0 || got.Shared {
		t.Errorf("unexpected extras: %+v %+v %+v %v", got.Unreached, got.NotUsable, got.CouldntCheck, got.Shared)
	}
	if got.Note != "No connections were made. No key values are shown or saved." {
		t.Errorf("note: %q", got.Note)
	}
	if strings.Contains(out, a.KeyID) || strings.ContainsRune(out, '\x1b') {
		t.Errorf("the JSON holds the whole key ID or a terminal code")
	}
}
