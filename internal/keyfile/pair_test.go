package keyfile_test

import (
	"io/fs"
	"testing"

	"github.com/Allgoodok/credfall/internal/keyfile"
	"github.com/Allgoodok/credfall/internal/testhome"
)

func file(path string, mode fs.FileMode, data []byte) keyfile.File {
	return keyfile.File{Path: path, Mode: mode, Blocks: keyfile.Parse(data)}
}

func hasNote(c keyfile.Credential, kind keyfile.NoteKind) bool {
	for _, n := range c.Notes {
		if n.Kind == kind {
			return true
		}
	}
	return false
}

func one(t *testing.T, res keyfile.Result) keyfile.Credential {
	t.Helper()
	if len(res.Credentials) != 1 {
		t.Fatalf("got %d credentials, want 1", len(res.Credentials))
	}
	return res.Credentials[0]
}

// The same private key in two files is one credential with two locations.
func TestSameKeyInTwoFilesIsOneCredential(t *testing.T) {
	k := testhome.RSA(t)
	c := one(t, keyfile.Pair([]keyfile.File{
		file("/h/.ssh/id_rsa", 0o600, k.OpenSSH(t)),
		file("/h/.ssh/backup.pem", 0o600, k.LegacyPEM(t)),
		file("/h/.ssh/other.key", 0o600, k.PKCS8(t)),
	}))
	if len(c.Locations) != 3 {
		t.Errorf("got %d locations, want 3", len(c.Locations))
	}
	if c.Fingerprint != k.Fingerprint || c.Pairing != keyfile.PairExact {
		t.Errorf("fingerprint %q, pairing %v", c.Fingerprint, c.Pairing)
	}
}

func TestLinkedFileIsOneCredentialWithTwoLocations(t *testing.T) {
	k := testhome.Ed25519(t)
	f := file("/h/.ssh/id_ed25519", 0o600, k.OpenSSH(t))
	f.Aliases = []string{"/h/.ssh/link"}
	if c := one(t, keyfile.Pair([]keyfile.File{f})); len(c.Locations) != 2 {
		t.Errorf("got %d locations, want 2", len(c.Locations))
	}
}

// A locked OpenSSH key is matched to its public half without a passphrase.
func TestLockedOpenSSHKeyIsMatchedExactly(t *testing.T) {
	k := testhome.Ed25519(t)
	c := one(t, keyfile.Pair([]keyfile.File{
		file("/h/.ssh/id_ed25519", 0o600, k.OpenSSHLocked(t)),
		file("/h/.ssh/id_ed25519.pub", 0o644, k.PublicLine("me")),
	}))
	if !c.Locked || c.Pairing != keyfile.PairExact || c.Fingerprint != k.Fingerprint {
		t.Errorf("locked=%v pairing=%v fingerprint=%q", c.Locked, c.Pairing, c.Fingerprint)
	}
	if hasNote(c, keyfile.NotePubMismatch) || hasNote(c, keyfile.NoteGuessedPair) {
		t.Errorf("unexpected notes: %v", c.Notes)
	}
}

// An older locked PEM hides its public half. A .pub file next to it gives a
// fingerprint, marked as a guess.
func TestLockedLegacyKeyIsPairedByGuess(t *testing.T) {
	k := testhome.RSA(t)
	c := one(t, keyfile.Pair([]keyfile.File{
		file("/h/.ssh/id_rsa", 0o600, k.LegacyPEMLocked(t)),
		file("/h/.ssh/id_rsa.pub", 0o644, k.PublicLine("me")),
	}))
	if c.Pairing != keyfile.PairGuessed || c.Fingerprint != k.Fingerprint || !hasNote(c, keyfile.NoteGuessedPair) {
		t.Errorf("pairing=%v fingerprint=%q notes=%v", c.Pairing, c.Fingerprint, c.Notes)
	}

	alone := one(t, keyfile.Pair([]keyfile.File{file("/h/.ssh/id_rsa", 0o600, k.LegacyPEMLocked(t))}))
	if alone.Pairing != keyfile.PairNone || alone.Fingerprint != "" {
		t.Errorf("with no .pub file: pairing=%v fingerprint=%q", alone.Pairing, alone.Fingerprint)
	}
}

// A guess must not merge two files into one credential.
func TestGuessedPairsAreNotMerged(t *testing.T) {
	k := testhome.RSA(t)
	res := keyfile.Pair([]keyfile.File{
		file("/h/.ssh/a", 0o600, k.LegacyPEMLocked(t)),
		file("/h/.ssh/a.pub", 0o644, k.PublicLine("")),
		file("/h/.ssh/b", 0o600, k.LegacyPEMLocked(t)),
		file("/h/.ssh/b.pub", 0o644, k.PublicLine("")),
	})
	if len(res.Credentials) != 2 {
		t.Errorf("got %d credentials, want 2", len(res.Credentials))
	}
}

// A .pub file that belongs to another key is misleading, not dangerous.
func TestMismatchedPubFileIsNoted(t *testing.T) {
	k, other := testhome.Ed25519(t), testhome.Ed25519(t)
	c := one(t, keyfile.Pair([]keyfile.File{
		file("/h/.ssh/id_ed25519", 0o600, k.OpenSSH(t)),
		file("/h/.ssh/id_ed25519.pub", 0o644, other.PublicLine("")),
	}))
	if !hasNote(c, keyfile.NotePubMismatch) {
		t.Error("no mismatch note")
	}
	if c.Fingerprint != k.Fingerprint {
		t.Error("the fingerprint must come from the private key, not the .pub file")
	}
}

func TestKeyListedInAuthorizedKeysIsNoted(t *testing.T) {
	k, other := testhome.Ed25519(t), testhome.Ed25519(t)
	c := one(t, keyfile.Pair([]keyfile.File{
		file("/h/.ssh/id_ed25519", 0o600, k.OpenSSH(t)),
		file("/h/.ssh/authorized_keys", 0o600, append(testhome.AuthorizedKeysLine("no-pty", other), testhome.AuthorizedKeysLine("", k)...)),
	}))
	if !hasNote(c, keyfile.NoteOpensThisMachine) {
		t.Error("no note that the key also opens this machine")
	}

	unrelated := one(t, keyfile.Pair([]keyfile.File{
		file("/h/.ssh/id_ed25519", 0o600, k.OpenSSH(t)),
		file("/h/.ssh/authorized_keys", 0o600, testhome.AuthorizedKeysLine("", other)),
	}))
	if hasNote(unrelated, keyfile.NoteOpensThisMachine) {
		t.Error("note given for a key that isn't listed")
	}
}

func TestLoosePermissionsAreNoted(t *testing.T) {
	k := testhome.Ed25519(t)
	if c := one(t, keyfile.Pair([]keyfile.File{file("/h/.ssh/id", 0o644, k.OpenSSH(t))})); !hasNote(c, keyfile.NoteLoosePermissions) {
		t.Error("no note for a private key others can read")
	}
	if c := one(t, keyfile.Pair([]keyfile.File{file("/h/.ssh/id", 0o600, k.OpenSSH(t))})); hasNote(c, keyfile.NoteLoosePermissions) {
		t.Error("note given for a private key only the owner can read")
	}
}

// A passphrase on one copy protects nothing if another copy has none.
func TestLockedAndUnlockedCopies(t *testing.T) {
	k := testhome.Ed25519(t)
	for name, files := range map[string][]keyfile.File{
		"locked first":   {file("/h/.ssh/a", 0o600, k.OpenSSHLocked(t)), file("/h/.ssh/b", 0o600, k.OpenSSH(t))},
		"unlocked first": {file("/h/.ssh/a", 0o600, k.OpenSSH(t)), file("/h/.ssh/b", 0o600, k.OpenSSHLocked(t))},
	} {
		c := one(t, keyfile.Pair(files))
		if c.Locked || !hasNote(c, keyfile.NoteUnlockedCopy) {
			t.Errorf("%s: locked=%v notes=%v", name, c.Locked, c.Notes)
		}
	}
}

func TestCertificateIsAttachedToItsKey(t *testing.T) {
	k, ca := testhome.Ed25519(t), testhome.Ed25519(t)
	c := one(t, keyfile.Pair([]keyfile.File{
		file("/h/.ssh/id_ed25519", 0o600, k.OpenSSH(t)),
		file("/h/.ssh/id_ed25519-cert.pub", 0o644, k.Cert(t, ca, []string{"deploy"}, testhomeFuture())),
	}))
	if c.Cert == nil || len(c.Cert.Principals) != 1 || c.Cert.Principals[0] != "deploy" {
		t.Errorf("certificate details are %+v", c.Cert)
	}
}

// Public keys are kept as evidence, counted once for --verbose, and never
// become credentials.
func TestPublicMaterialGivesNoCredentials(t *testing.T) {
	ed, rsaKey, ca := testhome.Ed25519(t), testhome.RSA(t), testhome.Ed25519(t)
	hw := testhome.Hardware(t)
	res := keyfile.Pair([]keyfile.File{
		file("/h/.ssh/id_rsa", 0o600, rsaKey.PublicLine("named like a private key")),
		file("/h/.ssh/secret.pem", 0o600, ed.PKIXPublic(t)),
		file("/h/.ssh/id_ed25519.pub", 0o644, ed.PublicLine("")),
		file("/h/.ssh/id_ed25519-cert.pub", 0o644, ed.Cert(t, ca, []string{"deploy"}, testhomeFuture())),
		file("/h/.ssh/server.crt", 0o644, testhome.X509Cert(t)),
		file("/h/.ssh/hw.pub", 0o644, hw.PublicLine),
		file("/h/.ssh/authorized_keys", 0o600, testhome.AuthorizedKeysLine("", ed)),
		file("/h/.ssh/known_hosts", 0o644, append(testhome.KnownHostsLine("a.example.com", ed), testhome.HashedKnownHostsLine(t, rsaKey)...)),
	})
	if len(res.Credentials) != 0 {
		t.Fatalf("got %d credentials from public material, want 0", len(res.Credentials))
	}
	if res.PublicKeys != 7 {
		t.Errorf("counted %d public keys, want 7", res.PublicKeys)
	}
	if res.KnownHosts != 2 {
		t.Errorf("counted %d known_hosts entries, want 2", res.KnownHosts)
	}
}

func TestHardwareHandleIsNotACredential(t *testing.T) {
	hw := testhome.Hardware(t)
	res := keyfile.Pair([]keyfile.File{file("/h/.ssh/id_ed25519_sk", 0o600, hw.Private)})
	if len(res.Credentials) != 0 || len(res.Hardware) != 1 {
		t.Errorf("credentials=%d hardware=%d, want 0 and 1", len(res.Credentials), len(res.Hardware))
	}
}

func TestUnreadableIsListedNotCounted(t *testing.T) {
	res := keyfile.Pair([]keyfile.File{file("/h/.ssh/broken", 0o600, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnope\n-----END OPENSSH PRIVATE KEY-----\n"))})
	if len(res.Credentials) != 0 || len(res.Unreadable) != 1 {
		t.Errorf("credentials=%d unreadable=%d, want 0 and 1", len(res.Credentials), len(res.Unreadable))
	}
}
