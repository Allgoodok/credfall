// Package keyfile classifies key material by its content and pairs private
// keys with their public halves.
//
// It never keeps private key bytes. Parse returns only a class, a key type and
// the fingerprint of the public half.
package keyfile

import (
	"strings"
)

// Class says what a block of key material is.
type Class int

const (
	// Private is a private key that can be used as it is.
	Private Class = iota + 1
	// PrivateLocked is a private key protected by a passphrase.
	PrivateLocked
	// HardwareHandle is the file half of a hardware key. It is useless
	// without the physical key.
	HardwareHandle
	// Public is a public key. It opens nothing.
	Public
	// SSHCertificate is an OpenSSH certificate. It is public.
	SSHCertificate
	// X509Certificate is an X.509 certificate. It is public.
	X509Certificate
	// Unreadable is a key header with no valid key body.
	Unreadable
)

func (c Class) String() string {
	switch c {
	case Private:
		return "private key"
	case PrivateLocked:
		return "private key, locked"
	case HardwareHandle:
		return "hardware key handle"
	case Public:
		return "public key"
	case SSHCertificate:
		return "public SSH certificate"
	case X509Certificate:
		return "public certificate"
	case Unreadable:
		return "unreadable"
	}
	return "unknown"
}

// IsFinding reports whether a block of this class is a credential.
// Only private keys are. Public material never is.
func (c Class) IsFinding() bool { return c == Private || c == PrivateLocked }

// IsPublic reports whether a block of this class is public material.
func (c Class) IsPublic() bool {
	return c == Public || c == SSHCertificate || c == X509Certificate
}

// Block is one piece of key material found in a file.
type Block struct {
	Class  Class
	Format string // "openssh", "pem", "pkcs8", "putty", "public line", ...
	// KeyType is the SSH name of the key type, such as "ssh-ed25519".
	// It is empty when the type can't be read.
	KeyType string
	// Fingerprint is the SHA-256 fingerprint of the public half, in the form
	// ssh-keygen prints. It is empty when the public half can't be read.
	Fingerprint string
	// Line is the line the block starts on, counted from 1.
	Line int
	// Cert is set for OpenSSH certificates.
	Cert *CertInfo
	// Problem says why an Unreadable block could not be read.
	Problem string
}

// CertInfo holds the parts of an OpenSSH certificate that matter here.
type CertInfo struct {
	// ValidBefore is the expiry in seconds since 1970. The largest value
	// means the certificate never expires.
	ValidBefore uint64
	// Principals are the user names the certificate allows.
	Principals []string
}

const (
	problemNoBody  = "private key header with no valid key body"
	problemUnknown = "private key in a format that isn't recognised"

	// maxBlockLines bounds the search for the end of a block.
	maxBlockLines = 1000
)

// Parse finds every block of key material in data and classifies each one by
// its content. File names play no part.
func Parse(data []byte) []Block {
	lines := strings.Split(string(data), "\n")
	var out []Block
	add := func(b Block, line int) {
		b.Line = line + 1
		out = append(out, b)
	}
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		switch {
		case isPEMBegin(t):
			label := t[len("-----BEGIN ") : len(t)-len("-----")]
			end := findLine(lines, i+1, "-----END "+label+"-----")
			if end < 0 {
				if isPrivateLabel(label) {
					add(Block{Class: Unreadable, Format: "pem", Problem: problemNoBody}, i)
				}
				continue
			}
			b, ok := parsePEM(label, lines[i:end+1])
			if !ok {
				continue
			}
			add(b, i)
			if b.Class != Unreadable {
				i = end
			}
		case t == "---- BEGIN SSH2 PUBLIC KEY ----":
			end := findLine(lines, i+1, "---- END SSH2 PUBLIC KEY ----")
			if end < 0 {
				continue
			}
			if b, ok := parseSSH2Public(lines[i+1 : end]); ok {
				add(b, i)
				i = end
			}
		case strings.HasPrefix(t, "PuTTY-User-Key-File-"):
			b, last := parsePuTTY(lines, i)
			add(b, i)
			i = last
		default:
			if b, ok := parsePublicLine(t); ok {
				add(b, i)
			}
		}
	}
	return out
}

func isPEMBegin(t string) bool {
	return len(t) > len("-----BEGIN -----") &&
		strings.HasPrefix(t, "-----BEGIN ") && strings.HasSuffix(t, "-----")
}

func isPrivateLabel(label string) bool { return strings.Contains(label, "PRIVATE KEY") }

// findLine returns the index of the first line at or after from that equals
// want once trimmed, or -1.
func findLine(lines []string, from int, want string) int {
	limit := from + maxBlockLines
	if limit > len(lines) {
		limit = len(lines)
	}
	for i := from; i < limit; i++ {
		if strings.TrimSpace(lines[i]) == want {
			return i
		}
	}
	return -1
}

func unreadable(format, problem string) Block {
	return Block{Class: Unreadable, Format: format, Problem: problem}
}
