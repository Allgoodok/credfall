package keyfile_test

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Allgoodok/credfall/internal/keyfile"
	"github.com/Allgoodok/credfall/internal/testhome"
)

func testhomeFuture() time.Time { return time.Now().Add(24 * time.Hour) }

// These tests settle facts that HANDOVER.md marks [verify], and check our own
// readers against the SSH library.

// Section 4.3, point 2: for a locked key in OpenSSH format, the library
// returns the public half in PassphraseMissingError.PublicKey.
func TestVerifyLockedOpenSSHKeyGivesPublicHalf(t *testing.T) {
	for name, k := range map[string]testhome.Key{
		"Ed25519": testhome.Ed25519(t),
		"RSA":     testhome.RSA(t),
		"ECDSA":   testhome.ECDSA(t),
	} {
		_, err := ssh.ParseRawPrivateKey(k.OpenSSHLocked(t))
		var missing *ssh.PassphraseMissingError
		if !errors.As(err, &missing) {
			t.Fatalf("%s: got %v, want a PassphraseMissingError", name, err)
		}
		if missing.PublicKey == nil {
			t.Fatalf("%s: PublicKey is nil. The claim in section 4.3 is wrong", name)
		}
		if got := ssh.FingerprintSHA256(missing.PublicKey); got != k.Fingerprint {
			t.Errorf("%s: library fingerprint %q, want %q", name, got, k.Fingerprint)
		}
		// Our own reader must agree, without the passphrase.
		if got := keyfile.Parse(k.OpenSSHLocked(t))[0].Fingerprint; got != k.Fingerprint {
			t.Errorf("%s: our fingerprint %q, want %q", name, got, k.Fingerprint)
		}
	}
}

// Section 4.3, point 4: an older locked PEM does not give up its public half.
func TestVerifyLockedLegacyPEMHidesPublicHalf(t *testing.T) {
	k := testhome.RSA(t)
	_, err := ssh.ParseRawPrivateKey(k.LegacyPEMLocked(t))
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		t.Fatalf("got %v, want a PassphraseMissingError", err)
	}
	if missing.PublicKey != nil {
		t.Error("the library returned a public half for a locked legacy PEM")
	}
}

// Our fingerprints must be the ones ssh-keygen and the library print.
func TestFingerprintsMatchTheLibrary(t *testing.T) {
	for name, k := range map[string]testhome.Key{
		"Ed25519": testhome.Ed25519(t),
		"RSA":     testhome.RSA(t),
		"ECDSA":   testhome.ECDSA(t),
	} {
		signer, err := ssh.ParsePrivateKey(k.OpenSSH(t))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := ssh.FingerprintSHA256(signer.PublicKey())
		for format, data := range map[string][]byte{
			"OpenSSH":     k.OpenSSH(t),
			"PKCS#8":      k.PKCS8(t),
			"PuTTY":       k.PuTTY(t, 3, false),
			"public line": k.PublicLine(""),
			"PKIX":        k.PKIXPublic(t),
		} {
			if got := keyfile.Parse(data)[0].Fingerprint; got != want {
				t.Errorf("%s, %s: fingerprint %q, want %q", name, format, got, want)
			}
		}
	}
}

// The library's answer for a hardware key file is recorded, not required: our
// own reader handles these files, so a change in the library breaks nothing.
func TestVerifyLibraryOnHardwareKey(t *testing.T) {
	hw := testhome.Hardware(t)
	_, err := ssh.ParseRawPrivateKey(hw.Private)
	t.Logf("x/crypto/ssh on a hardware key file: %v", err)
	if b := keyfile.Parse(hw.Private); len(b) != 1 || b[0].Class != keyfile.HardwareHandle {
		t.Errorf("our reader gives %v", b)
	}
}
