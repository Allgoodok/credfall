package aws

import (
	"encoding/base32"
	"fmt"
	"regexp"
)

var (
	keyIDShape   = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{16,124}$`)
	accountShape = regexp.MustCompile(`^[0-9]{12}$`)
	roleARNShape = regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_/-]{1,512})$`)
	assumedShape = regexp.MustCompile(`^arn:aws[a-z-]*:sts::([0-9]{12}):assumed-role/([A-Za-z0-9+=,.@_-]{1,64})/`)
	roleName     = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,64}$`)
	hostShape    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// Kind is the kind of an AWS access key, read from the start of its ID.
type Kind int

const (
	// Other is a key whose ID doesn't look like an AWS one. Other services
	// that copy the S3 interface store their keys in the same files.
	Other Kind = iota
	// LongTerm keys start with AKIA and work until they are revoked.
	LongTerm
	// Temporary keys start with ASIA and need a session token.
	Temporary
)

func kindOf(id string) Kind {
	if !keyIDShape.MatchString(id) {
		return Other
	}
	if id[:4] == "ASIA" {
		return Temporary
	}
	return LongTerm
}

// maskKeyID returns a key ID with its middle removed. The ID is an
// identifier, not a secret, but nobody needs all of it to recognise a key.
// An ID that doesn't have the expected shape is not shown at all: the field
// may hold something else, such as a secret pasted into the wrong line.
func maskKeyID(id string) string {
	if !keyIDShape.MatchString(id) {
		return ""
	}
	return id[:4] + "…" + id[len(id)-4:]
}

// AccountFromKeyID works out the account number from an access key ID.
//
// The method comes from published research and isn't an AWS guarantee, so the
// result is always a guess. Key IDs in the older format don't hold the
// account. They are recognised by their first bit, and give no result.
func AccountFromKeyID(id string) (string, bool) {
	if !keyIDShape.MatchString(id) {
		return "", false
	}
	raw, err := base32.StdEncoding.DecodeString(id[4:20])
	if err != nil || len(raw) < 6 {
		return "", false
	}
	if raw[0]&0x80 == 0 {
		return "", false
	}
	var n uint64
	for _, b := range raw[:6] {
		n = n<<8 | uint64(b)
	}
	return fmt.Sprintf("%012d", (n&0x7fffffffff80)>>7), true
}
