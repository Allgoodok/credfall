package keyfile_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/keyfile"
	"github.com/Allgoodok/credfall/internal/testhome"
)

const anyFingerprint = "*"

type row struct {
	name string
	data []byte
	want []keyfile.Class
	// fp is the fingerprint the first block must have. "" means it must
	// have none, and anyFingerprint means it isn't checked.
	fp string
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func randomPEM(t *testing.T, label string) []byte {
	t.Helper()
	b := make([]byte, 200)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: b})
}

// TestTable41 has one case for each row of table 4.1 in HANDOVER.md, locked
// and unlocked where that applies.
func TestTable41(t *testing.T) {
	ed, rsaKey, ec, dsaKey, ca := testhome.Ed25519(t), testhome.RSA(t), testhome.ECDSA(t), testhome.DSA(t), testhome.Ed25519(t)
	hw := testhome.Hardware(t)
	expiry := time.Now().Add(24 * time.Hour)
	cert := ed.Cert(t, ca, []string{"deploy", "root"}, expiry)

	private := []keyfile.Class{keyfile.Private}
	locked := []keyfile.Class{keyfile.PrivateLocked}
	public := []keyfile.Class{keyfile.Public}

	rows := []row{
		// BEGIN OPENSSH PRIVATE KEY
		{"OpenSSH, Ed25519", ed.OpenSSH(t), private, ed.Fingerprint},
		{"OpenSSH, RSA", rsaKey.OpenSSH(t), private, rsaKey.Fingerprint},
		{"OpenSSH, ECDSA", ec.OpenSSH(t), private, ec.Fingerprint},
		{"OpenSSH, Ed25519, locked", ed.OpenSSHLocked(t), locked, ed.Fingerprint},
		{"OpenSSH, RSA, locked", rsaKey.OpenSSHLocked(t), locked, rsaKey.Fingerprint},
		{"OpenSSH, ECDSA, locked", ec.OpenSSHLocked(t), locked, ec.Fingerprint},

		// BEGIN RSA / EC / DSA PRIVATE KEY
		{"RSA PRIVATE KEY", rsaKey.LegacyPEM(t), private, rsaKey.Fingerprint},
		{"EC PRIVATE KEY", ec.LegacyPEM(t), private, ec.Fingerprint},
		{"DSA PRIVATE KEY", dsaKey.LegacyPEM(t), private, dsaKey.Fingerprint},
		{"RSA PRIVATE KEY, locked", rsaKey.LegacyPEMLocked(t), locked, ""},
		{"EC PRIVATE KEY, locked", ec.LegacyPEMLocked(t), locked, ""},
		{"DSA PRIVATE KEY, locked", dsaKey.LegacyPEMLocked(t), locked, ""},

		// BEGIN PRIVATE KEY (PKCS#8)
		{"PKCS#8, RSA", rsaKey.PKCS8(t), private, rsaKey.Fingerprint},
		{"PKCS#8, ECDSA", ec.PKCS8(t), private, ec.Fingerprint},
		{"PKCS#8, Ed25519", ed.PKCS8(t), private, ed.Fingerprint},
		{"PKCS#8, a key type Go can't read", testhome.UnknownPKCS8(t), private, ""},

		// BEGIN ENCRYPTED PRIVATE KEY
		{"encrypted PKCS#8", testhome.EncryptedPKCS8(t), locked, ""},

		// PuTTY-User-Key-File-2 and -3
		{"PuTTY 2", ed.PuTTY(t, 2, false), private, ed.Fingerprint},
		{"PuTTY 3", rsaKey.PuTTY(t, 3, false), private, rsaKey.Fingerprint},
		{"PuTTY 2, locked", ed.PuTTY(t, 2, true), locked, ed.Fingerprint},
		{"PuTTY 3, locked", ec.PuTTY(t, 3, true), locked, ec.Fingerprint},

		// A line starting ssh-ed25519, ssh-rsa, ecdsa-sha2-...
		{"public line, Ed25519", ed.PublicLine("me@laptop"), public, ed.Fingerprint},
		{"public line, RSA", rsaKey.PublicLine(""), public, rsaKey.Fingerprint},
		{"public line, ECDSA", ec.PublicLine("me@laptop"), public, ec.Fingerprint},
		{"public line, DSA", dsaKey.PublicLine(""), public, dsaKey.Fingerprint},
		{"public line, hardware key", hw.PublicLine, public, hw.Fingerprint},

		// BEGIN PUBLIC KEY, BEGIN RSA PUBLIC KEY, BEGIN SSH2 PUBLIC KEY
		{"BEGIN PUBLIC KEY", ed.PKIXPublic(t), public, ed.Fingerprint},
		{"BEGIN PUBLIC KEY, RSA", rsaKey.PKIXPublic(t), public, rsaKey.Fingerprint},
		{"BEGIN RSA PUBLIC KEY", rsaKey.RSAPublic(t), public, rsaKey.Fingerprint},
		{"BEGIN SSH2 PUBLIC KEY", ed.SSH2Public(), public, ed.Fingerprint},
		{"BEGIN SSH2 PUBLIC KEY, five dashes", pem.EncodeToMemory(&pem.Block{Type: "SSH2 PUBLIC KEY", Bytes: ed.Blob}), public, ed.Fingerprint},

		// ssh-...-cert-v01@openssh.com
		{"OpenSSH certificate", cert, []keyfile.Class{keyfile.SSHCertificate}, ed.Fingerprint},

		// BEGIN CERTIFICATE
		{"X.509 certificate", testhome.X509Cert(t), []keyfile.Class{keyfile.X509Certificate}, ""},

		// known_hosts entries
		{"known_hosts entry", testhome.KnownHostsLine("bastion.example.com,192.0.2.7", ed), public, ed.Fingerprint},
		{"known_hosts entry, hidden host", testhome.HashedKnownHostsLine(t, rsaKey), public, rsaKey.Fingerprint},
		{"known_hosts entry, with a marker", testhome.KnownHostsLine("@cert-authority *.example.com", ca), public, ca.Fingerprint},

		// authorized_keys entries
		{"authorized_keys entry", testhome.AuthorizedKeysLine("", ed), public, ed.Fingerprint},
		{"authorized_keys entry, with options", testhome.AuthorizedKeysLine(`command="/bin/echo hi there",no-pty,from="10.0.0.0/8"`, ec), public, ec.Fingerprint},

		// Private key type sk-ssh-ed25519@openssh.com
		{"hardware key handle", hw.Private, []keyfile.Class{keyfile.HardwareHandle}, hw.Fingerprint},

		// A file can hold several blocks. Each is classified.
		{"private key, then its certificate", join(ed.OpenSSH(t), cert), []keyfile.Class{keyfile.Private, keyfile.SSHCertificate}, ed.Fingerprint},
		{"private key, then a public line", join(rsaKey.LegacyPEM(t), ed.PublicLine("x")), []keyfile.Class{keyfile.Private, keyfile.Public}, rsaKey.Fingerprint},
		{"two private keys", join(ed.OpenSSH(t), []byte("\n"), ec.OpenSSHLocked(t)), []keyfile.Class{keyfile.Private, keyfile.PrivateLocked}, ed.Fingerprint},
		{"text, then a private key", join([]byte("# my deploy key\n\n"), ed.OpenSSH(t)), private, ed.Fingerprint},

		// The same content, written differently.
		{"Windows line endings", bytes.ReplaceAll(ed.OpenSSH(t), []byte("\n"), []byte("\r\n")), private, ed.Fingerprint},
		{"indented", []byte("    " + strings.ReplaceAll(string(ed.OpenSSH(t)), "\n", "\n    ")), private, ed.Fingerprint},
		{"locked legacy PEM, Windows line endings", bytes.ReplaceAll(rsaKey.LegacyPEMLocked(t), []byte("\n"), []byte("\r\n")), locked, ""},
	}

	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			blocks := keyfile.Parse(r.data)
			var got []keyfile.Class
			for _, b := range blocks {
				got = append(got, b.Class)
			}
			if len(got) != len(r.want) {
				t.Fatalf("got %v, want %v", got, r.want)
			}
			for i := range got {
				if got[i] != r.want[i] {
					t.Fatalf("got %v, want %v", got, r.want)
				}
			}
			if r.fp != anyFingerprint && blocks[0].Fingerprint != r.fp {
				t.Errorf("fingerprint is %q, want %q", blocks[0].Fingerprint, r.fp)
			}
			for _, b := range blocks {
				if b.Line < 1 {
					t.Errorf("block has line %d", b.Line)
				}
				if b.Class.IsFinding() && b.Class.IsPublic() {
					t.Errorf("%v is both a finding and public", b.Class)
				}
			}
		})
	}

	t.Run("certificate details", func(t *testing.T) {
		b := keyfile.Parse(cert)[0]
		if b.Cert == nil {
			t.Fatal("no certificate details")
		}
		if got := strings.Join(b.Cert.Principals, ","); got != "deploy,root" {
			t.Errorf("allowed user names are %q", got)
		}
		if b.Cert.ValidBefore != uint64(expiry.Unix()) {
			t.Errorf("expiry is %d, want %d", b.Cert.ValidBefore, expiry.Unix())
		}
	})
}

// TestPublicMaterialIsNeverAFinding is the rule developers will judge the
// tool on: reporting a public key as a leaked key is a release blocker.
func TestPublicMaterialIsNeverAFinding(t *testing.T) {
	for _, c := range []keyfile.Class{keyfile.Public, keyfile.SSHCertificate, keyfile.X509Certificate, keyfile.HardwareHandle, keyfile.Unreadable} {
		if c.IsFinding() {
			t.Errorf("%v counts as a finding", c)
		}
	}
	for _, c := range []keyfile.Class{keyfile.Private, keyfile.PrivateLocked} {
		if !c.IsFinding() {
			t.Errorf("%v doesn't count as a finding", c)
		}
	}
}

// TestHeaderWithoutValidBody: a header with no valid key body is
// "unreadable", not a finding.
func TestHeaderWithoutValidBody(t *testing.T) {
	ed := testhome.Ed25519(t)
	whole := string(ed.OpenSSH(t))
	cut := whole[:strings.Index(whole, "-----END")]
	half := base64.StdEncoding.EncodeToString([]byte("openssh-key-v1\x00\x00\x00\x00\x04none"))

	cases := map[string]string{
		"empty OpenSSH block":       "-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----\n",
		"not base64":                "-----BEGIN OPENSSH PRIVATE KEY-----\nthis is not a key!\n-----END OPENSSH PRIVATE KEY-----\n",
		"no end line":               cut,
		"header alone":              "-----BEGIN RSA PRIVATE KEY-----\n",
		"OpenSSH, random body":      string(randomPEM(t, "OPENSSH PRIVATE KEY")),
		"OpenSSH, cut short":        "-----BEGIN OPENSSH PRIVATE KEY-----\n" + half + "\n-----END OPENSSH PRIVATE KEY-----\n",
		"RSA, random body":          string(randomPEM(t, "RSA PRIVATE KEY")),
		"EC, random body":           string(randomPEM(t, "EC PRIVATE KEY")),
		"DSA, random body":          string(randomPEM(t, "DSA PRIVATE KEY")),
		"PKCS#8, random body":       string(randomPEM(t, "PRIVATE KEY")),
		"encrypted PKCS#8, random":  string(randomPEM(t, "ENCRYPTED PRIVATE KEY")),
		"locked legacy PEM, empty":  "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n-----END RSA PRIVATE KEY-----\n",
		"a format nobody knows":     string(randomPEM(t, "FUTURE PRIVATE KEY")),
		"PuTTY, header alone":       "PuTTY-User-Key-File-3: ssh-ed25519\n",
		"PuTTY, no private part":    "PuTTY-User-Key-File-2: ssh-ed25519\nEncryption: none\nComment: x\nPublic-Lines: 1\n" + base64.StdEncoding.EncodeToString(ed.Blob) + "\n",
		"PuTTY, unknown version":    "PuTTY-User-Key-File-9: ssh-ed25519\nEncryption: none\n",
		"PuTTY, wrong type claimed": strings.Replace(string(ed.PuTTY(t, 2, false)), ": ssh-ed25519", ": ssh-rsa", 1),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			blocks := keyfile.Parse([]byte(data))
			if len(blocks) == 0 {
				t.Fatal("nothing reported; it must be listed as unreadable")
			}
			for _, b := range blocks {
				if b.Class.IsFinding() {
					t.Errorf("reported as a finding: %v", b.Class)
				}
				if b.Class == keyfile.Unreadable && b.Problem == "" {
					t.Error("unreadable, but no reason given")
				}
			}
			if blocks[0].Class != keyfile.Unreadable {
				t.Errorf("first block is %v, want unreadable", blocks[0].Class)
			}
		})
	}
}

func TestNotKeyMaterial(t *testing.T) {
	ed := testhome.Ed25519(t)
	line := string(ed.PublicLine(""))
	cases := map[string]string{
		"empty":                   "",
		"plain text":              "Host bastion\n  User deploy\n  IdentityFile ~/.ssh/id_ed25519\n",
		"a key type and no key":   "ssh-ed25519\n",
		"a key type and nonsense": "ssh-ed25519 not-a-key me@laptop\n",
		"a blob cut short":        line[:40] + "\n",
		"the wrong type named":    strings.Replace(line, "ssh-ed25519", "ssh-rsa", 1),
		"a commented-out key":     "# " + line,
		"a certificate request":   string(randomPEM(t, "CERTIFICATE REQUEST")),
		"placeholders":            "aws_secret_access_key = xxxx\ntoken: <token>\nKEY=${TOKEN}\npassword=changeme\n",
		"an end line alone":       "-----END OPENSSH PRIVATE KEY-----\n",
		"dashes":                  "-----BEGIN -----\n----------\n",
		"binary":                  "\x00\x01\x02\xff\xfe\n\x00\n",
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if blocks := keyfile.Parse([]byte(data)); len(blocks) != 0 {
				t.Errorf("reported %v", blocks)
			}
		})
	}
}
