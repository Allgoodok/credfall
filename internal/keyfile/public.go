package keyfile

import (
	"encoding/base64"
	"strings"
)

// maxPublicLine bounds the length of a line searched for a public key.
const maxPublicLine = 64 << 10

// parsePublicLine finds a public key written on one line, as in a .pub file,
// authorized_keys or known_hosts.
//
// The key may follow options, a host name or a marker, so every field is
// tried. A field counts as a key type only if the next field decodes to a key
// blob that names the same type.
func parsePublicLine(line string) (Block, bool) {
	if len(line) < 20 || len(line) > maxPublicLine || strings.HasPrefix(line, "#") {
		return Block{}, false
	}
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		// Every key blob starts with a short length, which encodes as "AAAA".
		if !strings.HasPrefix(fields[i+1], "AAAA") {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[i+1])
		if err != nil {
			blob, err = base64.RawStdEncoding.DecodeString(fields[i+1])
			if err != nil {
				continue
			}
		}
		if blobType(blob) != fields[i] {
			continue
		}
		if b, ok := describePublic(blob, "public line"); ok {
			return b, true
		}
	}
	return Block{}, false
}

// parseSSH2Public handles the body of an RFC 4716 public key file. lines
// holds what sits between the BEGIN and END lines.
func parseSSH2Public(lines []string) (Block, bool) {
	var sb strings.Builder
	continued := false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if continued || strings.Contains(t, ":") {
			// A header line, which may continue on the next line.
			continued = strings.HasSuffix(t, "\\")
			continue
		}
		sb.WriteString(t)
	}
	blob, err := base64.StdEncoding.DecodeString(sb.String())
	if err != nil {
		return Block{}, false
	}
	return describePublic(blob, "ssh2")
}
