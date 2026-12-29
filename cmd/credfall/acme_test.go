package main

import (
	"strings"
	"testing"

	"github.com/Allgoodok/credfall/internal/testhome"
)

// Acme's invented home directory gives the list worked out by hand from
// section 14: four credentials, three roles, four servers.
func TestScanOfAcme(t *testing.T) {
	a := testhome.NewAcme(t)
	out := mustScan(t, a.Home, "--verbose")

	masked := a.KeyID[:4] + "…" + a.KeyID[len(a.KeyID)-4:]
	for _, want := range []string{
		"Found 4 credentials on this laptop: 1 AWS, 1 GitHub, 2 SSH.\n",

		"AWS key " + masked + `, profile "ci"` + "\n",
		"long-term key in ~/.aws/credentials line 2\n",
		"account 1111…3333 (guessed from the key ID)\n",
		`can become role Deploy in account 1111…3333 (configured: profile "deploy", ~/.aws/config line 5)` + "\n",
		`can become role StagingAdmin in account 4444…6666 (configured: profile "staging", ~/.aws/config line 9)` + "\n",
		`can become role LogReader in account 1111…3333 (configured: profile "logs", ~/.aws/config line 13)` + "\n",
		"what else it opens: unknown offline\n",

		"GitHub classic personal token for github.com, user acme-dev\n",
		"in ~/.config/gh/hosts.yml line 3\n",
		"what it opens: unknown offline\n",

		"SSH key ~/.ssh/id_ed25519\n",
		"ssh-ed25519, no passphrase, " + a.Unlocked.Fingerprint + "\n",
		"opens bastion.example.com (alias bastion) as ops (configured: ~/.ssh/config line 4)\n",
		"opens db-1.example.com (alias db-1) as ops through bastion.example.com (configured: ~/.ssh/config line 10)\n",
		"opens db-2.example.com (alias db-2) as ops through bastion.example.com (configured: ~/.ssh/config line 10)\n",

		"SSH key ~/.ssh/build_key\n",
		"ssh-rsa, locked with a passphrase, " + a.Locked.Fingerprint + "\n",
		"opens build.example.com (alias build) as ci (configured: ~/.ssh/config line 15)\n",

		"Ignored 6 public keys (harmless on their own).\n",
		"known_hosts lists 2 server keys.",
		"Checked: ~/.aws/config, ~/.aws/credentials, ~/.config/gh/hosts.yml, ~/.ssh\n",
		"No connections were made. No key values are shown or saved.\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	for _, unwanted := range []string{"COULDN'T CHECK", "NOT USABLE", "HARDWARE KEYS", "(guessed:", "may open", a.KeyID} {
		if strings.Contains(out, unwanted) {
			t.Errorf("output has %q", unwanted)
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}
