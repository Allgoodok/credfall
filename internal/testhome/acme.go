package testhome

import (
	"fmt"
	"testing"
)

// Account numbers for Acme. They are the ones AWS uses in its own examples.
const (
	AcmeAccount        = "111122223333"
	AcmeStagingAccount = "444455556666"
)

// Acme is the invented home directory of a developer at Acme Robotics, the
// company the demo shows. Its keys are generated when the test runs.
type Acme struct {
	*Home
	// KeyID is the access key ID of the "ci" profile.
	KeyID string
	// Secrets are the values that must never be printed.
	Secrets []string
	// Unlocked and Locked are the two SSH keys.
	Unlocked, Locked Key
	// PrivateFiles are the contents of the private key files.
	PrivateFiles [][]byte
}

// NewAcme builds Acme's home directory:
//
//   - AWS profile "ci" with a stored key, and profiles "deploy", "staging"
//     and "logs" that become a role from it
//   - an SSH key with no passphrase for a bastion and the two databases
//     behind it, and a locked SSH key for a build server
//   - a classic GitHub token stored by the GitHub CLI
//   - six public keys
func NewAcme(tb testing.TB) *Acme {
	tb.Helper()
	a := &Acme{Home: New(tb)}

	a.KeyID = AWSKeyID(tb, "AKIA", AcmeAccount)
	secret := AWSSecret(tb)
	a.Write(".aws/credentials", []byte(fmt.Sprintf("[ci]\naws_access_key_id = %s\naws_secret_access_key = %s\n", a.KeyID, secret)))
	a.Write(".aws/config", []byte(fmt.Sprintf(`[profile ci]
region = eu-central-1

[profile deploy]
role_arn = arn:aws:iam::%[1]s:role/Deploy
source_profile = ci

[profile staging]
role_arn = arn:aws:iam::%[2]s:role/StagingAdmin
source_profile = ci

[profile logs]
role_arn = arn:aws:iam::%[1]s:role/LogReader
source_profile = ci
`, AcmeAccount, AcmeStagingAccount)))

	token := GitHubToken(tb, "ghp_")
	a.Write(".config/gh/hosts.yml", []byte(fmt.Sprintf("github.com:\n    user: acme-dev\n    oauth_token: %s\n    git_protocol: https\n", token)))
	a.Secrets = []string{secret, token}

	a.Unlocked, a.Locked = Ed25519(tb), RSA(tb)
	unlocked, locked := a.Unlocked.OpenSSH(tb), a.Locked.OpenSSHLocked(tb)
	a.Write(".ssh/id_ed25519", unlocked)
	a.Write(".ssh/build_key", locked)
	a.PrivateFiles = [][]byte{unlocked, locked}
	a.Write(".ssh/config", []byte(`Host bastion
  HostName bastion.example.com
  User ops
  IdentityFile ~/.ssh/id_ed25519

Host db-1 db-2
  HostName %h.example.com
  User ops
  ProxyJump bastion
  IdentityFile ~/.ssh/id_ed25519

Host build
  HostName build.example.com
  User ci
  IdentityFile ~/.ssh/build_key
  IdentitiesOnly yes
`))

	// Six public keys: the two halves above, two colleagues allowed to log
	// in to this machine, and two left over from other machines.
	a.WriteMode(".ssh/id_ed25519.pub", a.Unlocked.PublicLine("dev@acme-laptop"), 0o644)
	a.WriteMode(".ssh/build_key.pub", a.Locked.PublicLine("build"), 0o644)
	a.Write(".ssh/authorized_keys", append(AuthorizedKeysLine("", Ed25519(tb)), AuthorizedKeysLine("", ECDSA(tb))...))
	a.WriteMode(".ssh/old-laptop.pub", Ed25519(tb).PublicLine("dev@old-laptop"), 0o644)
	a.WriteMode(".ssh/colleague.pub", RSA(tb).PublicLine("colleague"), 0o644)
	a.WriteMode(".ssh/known_hosts", append(KnownHostsLine("bastion.example.com", Ed25519(tb)), KnownHostsLine("build.example.com", Ed25519(tb))...), 0o644)
	return a
}
