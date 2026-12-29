package testhome

import (
	"crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Key is a key pair generated for one test.
type Key struct {
	Private crypto.PrivateKey
	// Blob is the public half in SSH wire form.
	Blob []byte
	// Type is the SSH name of the key type.
	Type string
	// Fingerprint is what ssh-keygen would print for the public half.
	Fingerprint string
}

func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func random(tb testing.TB, n int) []byte {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}
	return b
}

func fromPublic(tb testing.TB, priv crypto.PrivateKey, pub crypto.PublicKey) Key {
	tb.Helper()
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		tb.Fatal(err)
	}
	blob := pk.Marshal()
	return Key{Private: priv, Blob: blob, Type: pk.Type(), Fingerprint: fingerprint(blob)}
}

// Ed25519 generates an Ed25519 key.
func Ed25519(tb testing.TB) Key {
	tb.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return fromPublic(tb, priv, pub)
}

// RSA generates a 2048-bit RSA key.
func RSA(tb testing.TB) Key {
	tb.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatal(err)
	}
	return fromPublic(tb, priv, &priv.PublicKey)
}

// ECDSA generates a P-256 key.
func ECDSA(tb testing.TB) Key {
	tb.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return fromPublic(tb, priv, &priv.PublicKey)
}

// DSA generates a DSA key. The blob is built by hand, because support for
// this old key type is being removed from SSH libraries.
func DSA(tb testing.TB) Key {
	tb.Helper()
	var priv dsa.PrivateKey
	if err := dsa.GenerateParameters(&priv.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		tb.Fatal(err)
	}
	if err := dsa.GenerateKey(&priv, rand.Reader); err != nil {
		tb.Fatal(err)
	}
	blob := sshString([]byte("ssh-dss"))
	for _, n := range []*big.Int{priv.P, priv.Q, priv.G, priv.Y} {
		b := n.Bytes()
		if len(b) > 0 && b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		blob = append(blob, sshString(b)...)
	}
	return Key{Private: &priv, Blob: blob, Type: "ssh-dss", Fingerprint: fingerprint(blob)}
}

func sshString(s []byte) []byte {
	out := make([]byte, 4, 4+len(s))
	binary.BigEndian.PutUint32(out, uint32(len(s)))
	return append(out, s...)
}

func pemBytes(typ string, headers map[string]string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Headers: headers, Bytes: der})
}

// OpenSSH returns the key in OpenSSH format with no passphrase.
func (k Key) OpenSSH(tb testing.TB) []byte {
	tb.Helper()
	blk, err := ssh.MarshalPrivateKey(k.Private, "test")
	if err != nil {
		tb.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}

// OpenSSHLocked returns the key in OpenSSH format, locked with a random
// passphrase that is thrown away.
func (k Key) OpenSSHLocked(tb testing.TB) []byte {
	tb.Helper()
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(k.Private, "test", random(tb, 16))
	if err != nil {
		tb.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}

func (k Key) legacy(tb testing.TB) (label string, der []byte) {
	tb.Helper()
	switch priv := k.Private.(type) {
	case *rsa.PrivateKey:
		return "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(priv)
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			tb.Fatal(err)
		}
		return "EC PRIVATE KEY", der
	case *dsa.PrivateKey:
		der, err := asn1.Marshal(struct {
			Version       int
			P, Q, G, Y, X *big.Int
		}{0, priv.P, priv.Q, priv.G, priv.Y, priv.X})
		if err != nil {
			tb.Fatal(err)
		}
		return "DSA PRIVATE KEY", der
	}
	tb.Fatalf("no legacy PEM format for %T", k.Private)
	return "", nil
}

// LegacyPEM returns the key in the older PEM format for its type.
func (k Key) LegacyPEM(tb testing.TB) []byte {
	tb.Helper()
	label, der := k.legacy(tb)
	return pemBytes(label, nil, der)
}

// LegacyPEMLocked returns a file shaped like the older PEM format locked
// with a passphrase. The body is random: nothing can read it without the
// passphrase, so nothing checks it.
func (k Key) LegacyPEMLocked(tb testing.TB) []byte {
	tb.Helper()
	label, der := k.legacy(tb)
	body := random(tb, (len(der)/16+1)*16)
	return pemBytes(label, map[string]string{
		"Proc-Type": "4,ENCRYPTED",
		"DEK-Info":  "AES-256-CBC," + strings.ToUpper(hex.EncodeToString(random(tb, 16))),
	}, body)
}

// PKCS8 returns the key as "BEGIN PRIVATE KEY".
func (k Key) PKCS8(tb testing.TB) []byte {
	tb.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k.Private)
	if err != nil {
		tb.Fatal(err)
	}
	return pemBytes("PRIVATE KEY", nil, der)
}

var (
	oidPBES2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidEd448 = asn1.ObjectIdentifier{1, 3, 101, 113}
)

// EncryptedPKCS8 returns a file shaped like "BEGIN ENCRYPTED PRIVATE KEY".
// The encrypted part is random.
func EncryptedPKCS8(tb testing.TB) []byte {
	tb.Helper()
	der, err := asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oidPBES2}, random(tb, 128)})
	if err != nil {
		tb.Fatal(err)
	}
	return pemBytes("ENCRYPTED PRIVATE KEY", nil, der)
}

// UnknownPKCS8 returns a well-formed "BEGIN PRIVATE KEY" of a key type the
// Go standard library can't read.
func UnknownPKCS8(tb testing.TB) []byte {
	tb.Helper()
	der, err := asn1.Marshal(struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: oidEd448}, random(tb, 59)})
	if err != nil {
		tb.Fatal(err)
	}
	return pemBytes("PRIVATE KEY", nil, der)
}

func wrap64(data []byte) []string {
	s := base64.StdEncoding.EncodeToString(data)
	var lines []string
	for len(s) > 64 {
		lines = append(lines, s[:64])
		s = s[64:]
	}
	return append(lines, s)
}

// PuTTY returns a file in PuTTY's format, version 2 or 3. The private part
// and the checksum are random, as nothing here checks them.
func (k Key) PuTTY(tb testing.TB, version int, locked bool) []byte {
	tb.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "PuTTY-User-Key-File-%d: %s\n", version, k.Type)
	if locked {
		b.WriteString("Encryption: aes256-cbc\n")
	} else {
		b.WriteString("Encryption: none\n")
	}
	b.WriteString("Comment: test\n")
	pub := wrap64(k.Blob)
	fmt.Fprintf(&b, "Public-Lines: %d\n%s\n", len(pub), strings.Join(pub, "\n"))
	if locked && version == 3 {
		b.WriteString("Key-Derivation: Argon2id\nArgon2-Memory: 8192\nArgon2-Passes: 13\nArgon2-Parallelism: 1\n")
		fmt.Fprintf(&b, "Argon2-Salt: %x\n", random(tb, 16))
	}
	priv := wrap64(random(tb, 96))
	fmt.Fprintf(&b, "Private-Lines: %d\n%s\n", len(priv), strings.Join(priv, "\n"))
	macLen := 20
	if version == 3 {
		macLen = 32
	}
	fmt.Fprintf(&b, "Private-MAC: %x\n", random(tb, macLen))
	return []byte(b.String())
}

// PublicLine returns the public half as one line, as in a .pub file.
func (k Key) PublicLine(comment string) []byte {
	line := k.Type + " " + base64.StdEncoding.EncodeToString(k.Blob)
	if comment != "" {
		line += " " + comment
	}
	return []byte(line + "\n")
}

func (k Key) cryptoPublic(tb testing.TB) crypto.PublicKey {
	tb.Helper()
	signer, ok := k.Private.(crypto.Signer)
	if !ok {
		tb.Fatalf("no public half for %T", k.Private)
	}
	return signer.Public()
}

// PKIXPublic returns the public half as "BEGIN PUBLIC KEY".
func (k Key) PKIXPublic(tb testing.TB) []byte {
	tb.Helper()
	der, err := x509.MarshalPKIXPublicKey(k.cryptoPublic(tb))
	if err != nil {
		tb.Fatal(err)
	}
	return pemBytes("PUBLIC KEY", nil, der)
}

// RSAPublic returns the public half of an RSA key as "BEGIN RSA PUBLIC KEY".
func (k Key) RSAPublic(tb testing.TB) []byte {
	tb.Helper()
	pub, ok := k.cryptoPublic(tb).(*rsa.PublicKey)
	if !ok {
		tb.Fatal("not an RSA key")
	}
	return pemBytes("RSA PUBLIC KEY", nil, x509.MarshalPKCS1PublicKey(pub))
}

// SSH2Public returns the public half in the RFC 4716 format, whose marker
// lines use four dashes.
func (k Key) SSH2Public() []byte {
	return []byte("---- BEGIN SSH2 PUBLIC KEY ----\n" +
		"Comment: \"test key\"\n" +
		strings.Join(wrap64(k.Blob), "\n") + "\n" +
		"---- END SSH2 PUBLIC KEY ----\n")
}

// Cert returns an OpenSSH certificate for the key, as one line, signed by ca.
func (k Key) Cert(tb testing.TB, ca Key, principals []string, validBefore time.Time) []byte {
	tb.Helper()
	pub, err := ssh.ParsePublicKey(k.Blob)
	if err != nil {
		tb.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(ca.Private)
	if err != nil {
		tb.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          1,
		CertType:        ssh.UserCert,
		KeyId:           "test",
		ValidPrincipals: principals,
		ValidBefore:     uint64(validBefore.Unix()),
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		tb.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(cert)
}

// X509Cert returns a self-signed X.509 certificate for a new key.
func X509Cert(tb testing.TB) []byte {
	tb.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		tb.Fatal(err)
	}
	return pemBytes("CERTIFICATE", nil, der)
}

// HardwareKey is the file half of an invented hardware key.
type HardwareKey struct {
	// Private is the handle file, in OpenSSH format.
	Private []byte
	// PublicLine is the matching .pub file.
	PublicLine  []byte
	Fingerprint string
}

// Hardware builds the files for a hardware-backed Ed25519 key. The handle is
// random: no physical key exists.
func Hardware(tb testing.TB) HardwareKey {
	tb.Helper()
	const typ = "sk-ssh-ed25519@openssh.com"
	pub := random(tb, 32)
	app := []byte("ssh:")

	blob := sshString([]byte(typ))
	blob = append(blob, sshString(pub)...)
	blob = append(blob, sshString(app)...)

	check := random(tb, 4)
	priv := append(append([]byte{}, check...), check...)
	priv = append(priv, sshString([]byte(typ))...)
	priv = append(priv, sshString(pub)...)
	priv = append(priv, sshString(app)...)
	priv = append(priv, 0x01)                         // flags
	priv = append(priv, sshString(random(tb, 64))...) // key handle
	priv = append(priv, sshString(nil)...)            // reserved
	priv = append(priv, sshString([]byte("test"))...) // comment
	for i := byte(1); len(priv)%8 != 0; i++ {
		priv = append(priv, i)
	}

	file := []byte("openssh-key-v1\x00")
	file = append(file, sshString([]byte("none"))...)
	file = append(file, sshString([]byte("none"))...)
	file = append(file, sshString(nil)...)
	file = append(file, 0, 0, 0, 1)
	file = append(file, sshString(blob)...)
	file = append(file, sshString(priv)...)

	return HardwareKey{
		Private:     pemBytes("OPENSSH PRIVATE KEY", nil, file),
		PublicLine:  []byte(typ + " " + base64.StdEncoding.EncodeToString(blob) + " test\n"),
		Fingerprint: fingerprint(blob),
	}
}

// KnownHostsLine returns a known_hosts entry for host.
func KnownHostsLine(host string, k Key) []byte {
	return append([]byte(host+" "), k.PublicLine("")...)
}

// HashedKnownHostsLine returns a known_hosts entry with a hidden host name.
func HashedKnownHostsLine(tb testing.TB, k Key) []byte {
	tb.Helper()
	host := "|1|" + base64.StdEncoding.EncodeToString(random(tb, 20)) +
		"|" + base64.StdEncoding.EncodeToString(random(tb, 20))
	return KnownHostsLine(host, k)
}

// AuthorizedKeysLine returns an authorized_keys entry with options.
func AuthorizedKeysLine(options string, k Key) []byte {
	if options == "" {
		return k.PublicLine("someone@example.com")
	}
	return append([]byte(options+" "), k.PublicLine("someone@example.com")...)
}

// Body returns the base64 text of a PEM file without its marker and header
// lines. Tests search output for pieces of it to prove no key bytes leak.
func Body(pemFile []byte) string {
	var b strings.Builder
	for _, line := range strings.Split(string(pemFile), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") || strings.Contains(line, ":") {
			continue
		}
		b.WriteString(line)
	}
	return b.String()
}
