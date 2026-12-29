package testhome

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"strconv"
	"testing"
)

const (
	alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	// secretChars is the alphabet AWS secret keys use. The two symbols make
	// the URL-encoded form of a value differ from the value itself.
	secretChars = alnum + "+/"
)

func pick(tb testing.TB, alphabet string, n int) string {
	tb.Helper()
	out := make([]byte, n)
	for i, b := range random(tb, n) {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out)
}

// Alnum returns n random letters and digits.
func Alnum(tb testing.TB, n int) string { return pick(tb, alnum, n) }

// Unique returns a random value of n characters to stand in for a secret.
// It is made when the test runs, so no two runs share one.
func Unique(tb testing.TB, n int) string { return pick(tb, secretChars, n) }

// AWSKeyID returns a new access key ID that starts with prefix, "AKIA" or
// "ASIA", and that holds account the way current AWS key IDs do.
func AWSKeyID(tb testing.TB, prefix, account string) string {
	tb.Helper()
	n, err := strconv.ParseUint(account, 10, 64)
	if err != nil || len(account) != 12 {
		tb.Fatalf("account must be 12 digits")
	}
	raw := random(tb, 10)
	v := uint64(1)<<47 | n<<7 | uint64(raw[5]&0x7f)
	for i := 5; i >= 0; i-- {
		raw[i] = byte(v)
		v >>= 8
	}
	return prefix + base32.StdEncoding.EncodeToString(raw)
}

// OldAWSKeyID returns a key ID in the older format, which holds no account.
func OldAWSKeyID(tb testing.TB) string {
	tb.Helper()
	raw := random(tb, 10)
	raw[0] &= 0x7f
	return "AKIA" + base32.StdEncoding.EncodeToString(raw)
}

// AWSSecret returns a new value shaped like an AWS secret key.
func AWSSecret(tb testing.TB) string { return Unique(tb, 40) }

// GitHubToken returns a new value shaped like a GitHub token with the given
// prefix, such as "ghp_".
func GitHubToken(tb testing.TB, prefix string) string { return prefix + Alnum(tb, 36) }

// HexToken returns 40 random hexadecimal characters, the shape of GitHub
// tokens before prefixes.
func HexToken(tb testing.TB) string { return hex.EncodeToString(random(tb, 20)) }

// LoginCacheName returns the file name "aws login" uses for a session.
func LoginCacheName(session string) string {
	sum := sha256.Sum256([]byte(session))
	return hex.EncodeToString(sum[:]) + ".json"
}
