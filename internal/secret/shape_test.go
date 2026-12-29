package secret

import (
	"crypto/rand"
	"strings"
	"testing"
)

func randomText(t *testing.T, alphabet string, n int) string {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, n)
	for i, b := range raw {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out)
}

func TestLooksLikeSecret(t *testing.T) {
	// Real names of every kind the tool prints.
	for _, name := range []string{
		"", "default", "ci", "prod-admin", "my admin", "octo-dev", "octo_corp", "x-access-token",
		"OrganizationAccountAccessRole", "AWSServiceRoleForAmazonEKS2Nodegroup",
		"AWSReservedSSO_AdministratorAccess_0123456789abcdef", "AWSReservedSSO_AWSPowerUserAccess_a1b2c3d4e5f6a7b8",
		"bastion.prod.example.com", "ec2-54-123-45-67.eu-west-1.compute.amazonaws.com", "ip-10-0-1-23.eu-west-1.compute.internal",
		"gke-prod-default-pool-1a2b3c4d-xyz1", "2001:db8::1", "node1234567890123456789012", "db-1", "*.fleet.example.com",
		"550e8400-e29b-41d4-a716-446655440000", "arn:aws:iam::111122223333:role/Deploy", "SHA256", "build_key",
		"a-very-long-host-name-made-of-words-and-hyphens.internal.example.com", "CompanyProductionReadOnlyAccessForAuditors",
	} {
		if LooksLikeSecret(name) {
			t.Errorf("the name %q was taken for a secret", name)
		}
		if Name(name) != name {
			t.Errorf("Name changed %q", name)
		}
	}

	// Shapes that are caught every time.
	hex := "0123456789abcdef"
	for _, value := range []string{
		"ghp_" + strings.Repeat("a", 36), "prefix-gho_short", "github_pat_" + strings.Repeat("b", 20),
		"-----BEGIN OPENSSH PRIVATE KEY-----", strings.Repeat(hex, 2), strings.ToUpper(strings.Repeat(hex, 2)) + hex[:8],
		"user." + strings.Repeat(hex, 3) + ".example.com", "a1B2c3D4e5F6g7H8i9J0k1L2",
	} {
		if !LooksLikeSecret(value) {
			t.Errorf("%q was not taken for a secret", value)
		}
		if Name(value) != HiddenName {
			t.Errorf("Name did not hide %q", value)
		}
	}

	// Random text is caught nearly every time. The check is a guess, so the
	// test asks for a rate, not for every case.
	const (
		alnum  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		base64 = alnum + "+/"
		rounds = 2000
	)
	for _, c := range []struct {
		what     string
		alphabet string
		length   int
		atLeast  int // per hundred
	}{
		{"an AWS secret key", base64, 40, 95},
		{"40 letters and digits", alnum, 40, 95},
		{"24 letters and digits", alnum, 24, 85},
		{"a long session token", base64, 300, 100},
	} {
		caught := 0
		for i := 0; i < rounds; i++ {
			if LooksLikeSecret(randomText(t, c.alphabet, c.length)) {
				caught++
			}
		}
		if caught*100 < c.atLeast*rounds {
			t.Errorf("%s: caught %d of %d, want at least %d%%", c.what, caught, rounds, c.atLeast)
		} else {
			t.Logf("%s: caught %d of %d", c.what, caught, rounds)
		}
	}
}
