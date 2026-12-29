package keyfile_test

import (
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/keyfile"
	"github.com/Allgoodok/credfall/internal/testhome"
)

// FuzzParse checks that no input makes the key reader crash, and that a
// reported block always makes sense. Seeds are generated when the test runs,
// so no key is stored in the repository.
func FuzzParse(f *testing.F) {
	ed, ec, ca := testhome.Ed25519(f), testhome.ECDSA(f), testhome.Ed25519(f)
	hw := testhome.Hardware(f)
	for _, seed := range [][]byte{
		ed.OpenSSH(f),
		ed.OpenSSHLocked(f),
		ec.LegacyPEM(f),
		ec.LegacyPEMLocked(f),
		ed.PKCS8(f),
		testhome.EncryptedPKCS8(f),
		ed.PuTTY(f, 2, false),
		ec.PuTTY(f, 3, true),
		ed.PublicLine("me@laptop"),
		ed.PKIXPublic(f),
		ed.SSH2Public(),
		ed.Cert(f, ca, []string{"deploy"}, time.Now().Add(time.Hour)),
		testhome.X509Cert(f),
		hw.Private,
		hw.PublicLine,
		testhome.KnownHostsLine("a.example.com", ed),
		[]byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
		[]byte("PuTTY-User-Key-File-2: ssh-rsa\nPublic-Lines: 999\n"),
		[]byte(""),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		blocks := keyfile.Parse(data)
		for _, b := range blocks {
			if b.Line < 1 {
				t.Fatalf("block on line %d", b.Line)
			}
			if b.Class < keyfile.Private || b.Class > keyfile.Unreadable {
				t.Fatalf("block with class %d", b.Class)
			}
			if b.Class == keyfile.Unreadable && b.Problem == "" {
				t.Fatal("unreadable block with no reason")
			}
		}
		res := keyfile.Pair([]keyfile.File{{Path: "/h/.ssh/x", Mode: 0o600, Blocks: blocks}})
		for _, c := range res.Credentials {
			if len(c.Locations) == 0 {
				t.Fatal("credential with no location")
			}
		}
	})
}
