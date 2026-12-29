package keyfile

import (
	"bytes"
	"strings"
)

const opensshMagic = "openssh-key-v1\x00"

// parseOpenSSH handles "BEGIN OPENSSH PRIVATE KEY".
//
// The file stores the public half outside the encrypted part, so the
// fingerprint is available without a passphrase. Only that outer part is read
// here. The private part is never parsed.
func parseOpenSSH(body []byte) Block {
	if !bytes.HasPrefix(body, []byte(opensshMagic)) {
		return unreadable("openssh", problemNoBody)
	}
	w := wire{b: body[len(opensshMagic):]}
	cipher := string(w.str())
	kdf := string(w.str())
	_ = w.str() // KDF options
	count := w.u32()
	pub := w.str()
	priv := w.str()
	keyType := blobType(pub)
	if w.bad || count != 1 || keyType == "" || len(priv) == 0 || cipher == "" {
		return unreadable("openssh", problemNoBody)
	}

	locked := cipher != "none"
	if !locked {
		// An unlocked private part starts with the same number written twice.
		if kdf != "none" || len(priv) < 8 || !bytes.Equal(priv[:4], priv[4:8]) {
			return unreadable("openssh", problemNoBody)
		}
	}

	b := Block{Format: "openssh", KeyType: keyType, Fingerprint: fingerprint(pub)}
	switch {
	case strings.HasPrefix(keyType, "sk-"):
		b.Class = HardwareHandle
	case locked:
		b.Class = PrivateLocked
	default:
		b.Class = Private
	}
	return b
}
