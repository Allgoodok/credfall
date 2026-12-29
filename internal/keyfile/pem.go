package keyfile

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
)

// parsePEM classifies one PEM block. lines runs from the BEGIN line to the
// END line. It returns false for blocks that are not key material.
func parsePEM(label string, lines []string) (Block, bool) {
	var sb strings.Builder
	for _, l := range lines {
		sb.WriteString(strings.TrimSpace(l))
		sb.WriteByte('\n')
	}
	private := isPrivateLabel(label)
	blk, _ := pem.Decode([]byte(sb.String()))
	if blk == nil || blk.Type != label {
		if private {
			return unreadable("pem", problemNoBody), true
		}
		return Block{}, false
	}

	switch label {
	case "OPENSSH PRIVATE KEY":
		return parseOpenSSH(blk.Bytes), true
	case "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY":
		return parseLegacyPrivate(label, blk), true
	case "PRIVATE KEY":
		return parsePKCS8(blk.Bytes), true
	case "ENCRYPTED PRIVATE KEY":
		return parseEncryptedPKCS8(blk.Bytes), true
	case "PUBLIC KEY":
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return unreadable("pem", "public key header with no valid key body"), true
		}
		kt, fp := fromCryptoPublic(pub)
		return Block{Class: Public, Format: "pem", KeyType: kt, Fingerprint: fp}, true
	case "RSA PUBLIC KEY":
		pub, err := x509.ParsePKCS1PublicKey(blk.Bytes)
		if err != nil {
			return unreadable("pem", "public key header with no valid key body"), true
		}
		kt, fp := fromCryptoPublic(pub)
		return Block{Class: Public, Format: "pem", KeyType: kt, Fingerprint: fp}, true
	case "SSH2 PUBLIC KEY":
		if b, ok := describePublic(blk.Bytes, "ssh2"); ok {
			return b, true
		}
		return unreadable("ssh2", "public key header with no valid key body"), true
	case "CERTIFICATE":
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return unreadable("pem", "certificate header with no valid body"), true
		}
		return Block{Class: X509Certificate, Format: "pem"}, true
	}
	if private {
		return unreadable("pem", problemUnknown), true
	}
	return Block{}, false
}

var legacyTypes = map[string]string{
	"RSA PRIVATE KEY": "ssh-rsa",
	"EC PRIVATE KEY":  "ecdsa",
	"DSA PRIVATE KEY": "ssh-dss",
}

// parseLegacyPrivate handles the older PEM formats, one per key type.
func parseLegacyPrivate(label string, blk *pem.Block) Block {
	if strings.Contains(blk.Headers["Proc-Type"], "ENCRYPTED") {
		// The public half is inside the encrypted part and can't be read.
		if len(blk.Bytes) == 0 {
			return unreadable("pem", problemNoBody)
		}
		return Block{Class: PrivateLocked, Format: "pem", KeyType: legacyTypes[label]}
	}
	b := Block{Class: Private, Format: "pem", KeyType: legacyTypes[label]}
	switch label {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			return unreadable("pem", problemNoBody)
		}
		if kt, fp := fromCryptoPublic(&k.PublicKey); fp != "" {
			b.KeyType, b.Fingerprint = kt, fp
		}
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			return unreadable("pem", problemNoBody)
		}
		if kt, fp := fromCryptoPublic(&k.PublicKey); fp != "" {
			b.KeyType, b.Fingerprint = kt, fp
		}
	case "DSA PRIVATE KEY":
		var k struct {
			Version       int
			P, Q, G, Y, X *big.Int
		}
		rest, err := asn1.Unmarshal(blk.Bytes, &k)
		if err != nil || len(rest) != 0 || !positive(k.P, k.Q, k.G, k.Y, k.X) {
			return unreadable("pem", problemNoBody)
		}
		blob := wireString([]byte("ssh-dss"))
		for _, n := range []*big.Int{k.P, k.Q, k.G, k.Y} {
			blob = append(blob, wireMPInt(n)...)
		}
		b.Fingerprint = fingerprint(blob)
	}
	return b
}

func positive(ns ...*big.Int) bool {
	for _, n := range ns {
		if n == nil || n.Sign() <= 0 {
			return false
		}
	}
	return true
}

// parsePKCS8 handles "BEGIN PRIVATE KEY".
func parsePKCS8(der []byte) Block {
	b := Block{Class: Private, Format: "pkcs8"}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		// A well-formed key of a type Go doesn't know is still a private key.
		var p8 struct {
			Version int
			Algo    pkix.AlgorithmIdentifier
			Key     []byte
			Attrs   asn1.RawValue `asn1:"optional,tag:0"`
			Public  asn1.RawValue `asn1:"optional,tag:1"`
		}
		rest, perr := asn1.Unmarshal(der, &p8)
		if perr != nil || len(rest) != 0 || len(p8.Key) == 0 {
			return unreadable("pkcs8", problemNoBody)
		}
		return b
	}
	var pub any
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	case ed25519.PrivateKey:
		pub = k.Public()
	}
	if pub != nil {
		b.KeyType, b.Fingerprint = fromCryptoPublic(pub)
	}
	return b
}

// parseEncryptedPKCS8 handles "BEGIN ENCRYPTED PRIVATE KEY". Only the outer
// shape can be checked without the passphrase.
func parseEncryptedPKCS8(der []byte) Block {
	var e struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}
	rest, err := asn1.Unmarshal(der, &e)
	if err != nil || len(rest) != 0 || len(e.Data) == 0 {
		return unreadable("pkcs8", problemNoBody)
	}
	return Block{Class: PrivateLocked, Format: "pkcs8"}
}
