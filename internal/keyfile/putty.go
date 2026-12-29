package keyfile

import (
	"encoding/base64"
	"strconv"
	"strings"
)

// parsePuTTY handles a PuTTY private key file that starts on lines[i]. It
// returns the block and the index of the last line it used.
//
// The public half is stored in plain text, so the fingerprint is available
// whether or not the key is locked.
func parsePuTTY(lines []string, i int) (Block, int) {
	bad := func(last int) (Block, int) { return unreadable("putty", problemNoBody), last }

	head := strings.TrimPrefix(strings.TrimSpace(lines[i]), "PuTTY-User-Key-File-")
	version, keyType, ok := strings.Cut(head, ":")
	keyType = strings.TrimSpace(keyType)
	if !ok || (version != "2" && version != "3") {
		return bad(i)
	}

	var (
		encryption string
		pub        []byte
		hasPrivate bool
	)
	j := i + 1
fields:
	for ; j < len(lines) && j < i+2*maxBlockLines; j++ {
		name, value, ok := strings.Cut(strings.TrimSpace(lines[j]), ":")
		if !ok {
			break
		}
		value = strings.TrimSpace(value)
		switch name {
		case "Encryption":
			encryption = value
		case "Public-Lines", "Private-Lines":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || n > maxBlockLines || j+n >= len(lines) {
				return bad(j)
			}
			var sb strings.Builder
			for _, l := range lines[j+1 : j+1+n] {
				sb.WriteString(strings.TrimSpace(l))
			}
			data, err := base64.StdEncoding.DecodeString(sb.String())
			if err != nil || len(data) == 0 {
				return bad(j + n)
			}
			if name == "Public-Lines" {
				pub = data
			} else {
				hasPrivate = true
			}
			j += n
		case "Private-MAC", "Private-Hash":
			j++
			break fields
		}
	}
	last := j - 1

	if encryption == "" || !hasPrivate || keyType == "" || blobType(pub) != keyType {
		return bad(last)
	}
	b := Block{Class: PrivateLocked, Format: "putty", KeyType: keyType, Fingerprint: fingerprint(pub)}
	if encryption == "none" {
		b.Class = Private
	}
	return b, last
}
