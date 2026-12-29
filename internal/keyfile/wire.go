package keyfile

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"
)

// wire reads the length-prefixed fields used by SSH key formats.
type wire struct {
	b   []byte
	bad bool
}

func (w *wire) u32() uint32 {
	if w.bad || len(w.b) < 4 {
		w.bad = true
		return 0
	}
	v := binary.BigEndian.Uint32(w.b)
	w.b = w.b[4:]
	return v
}

func (w *wire) str() []byte {
	n := w.u32()
	if w.bad || uint64(n) > uint64(len(w.b)) {
		w.bad = true
		return nil
	}
	s := w.b[:n]
	w.b = w.b[n:]
	return s
}

func wireString(s []byte) []byte {
	out := make([]byte, 4, 4+len(s))
	binary.BigEndian.PutUint32(out, uint32(len(s)))
	return append(out, s...)
}

func wireMPInt(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return wireString(b)
}

// blobType returns the key type named at the start of a public key blob, or
// "" if the blob isn't shaped like one.
func blobType(blob []byte) string {
	w := wire{b: blob}
	t := w.str()
	if w.bad || len(t) == 0 || len(t) > 64 || len(w.b) == 0 {
		return ""
	}
	for _, c := range t {
		if c <= ' ' || c > '~' {
			return ""
		}
	}
	if strings.Contains(string(t), "-cert-v") {
		// Certificates hold fixed-width numbers too. describePublic checks
		// them with the SSH library.
		return string(t)
	}
	// Every plain public key is a run of length-prefixed fields that uses up
	// the blob exactly. A blob that was cut short fails here.
	for len(w.b) > 0 {
		w.str()
		if w.bad {
			return ""
		}
	}
	return string(t)
}

// fingerprint returns the SHA-256 fingerprint of a public key blob, in the
// form ssh-keygen prints.
func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// describePublic classifies a public key blob.
func describePublic(blob []byte, format string) (Block, bool) {
	t := blobType(blob)
	if t == "" {
		return Block{}, false
	}
	b := Block{Class: Public, Format: format, KeyType: t, Fingerprint: fingerprint(blob)}
	if !strings.Contains(t, "-cert-v") {
		return b, true
	}
	// A certificate is identified by the key it certifies, as ssh-keygen does.
	pk, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return Block{}, false
	}
	c, ok := pk.(*ssh.Certificate)
	if !ok {
		return Block{}, false
	}
	b.Class = SSHCertificate
	b.KeyType = c.Key.Type()
	b.Fingerprint = fingerprint(c.Key.Marshal())
	b.Cert = &CertInfo{
		ValidBefore: c.ValidBefore,
		Principals:  append([]string(nil), c.ValidPrincipals...),
	}
	return b, true
}

// fromCryptoPublic returns the SSH type and fingerprint of a public key from
// the standard library, or empty strings if SSH has no form for it.
func fromCryptoPublic(pub any) (keyType, fp string) {
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", ""
	}
	return pk.Type(), fingerprint(pk.Marshal())
}
