package report

import (
	"strings"
	"testing"

	"github.com/Allgoodok/credfall/internal/scan/github"
)

// Advice never says to delete anything, never gives a command and never
// calls anything safe. Every kind of GitHub token has advice of its own.
func TestAdviceWording(t *testing.T) {
	all := []string{
		adviceAWSStored, adviceAWSEnv, adviceAWSTemporary, adviceAWSLogin, adviceAWSOther, adviceSSO,
		adviceTokenOwn, adviceTokenFine, adviceTokenApp, adviceTokenShort, advicePassword,
		adviceSSHOpen, adviceSSHLocked,
	}
	for _, kind := range []github.Kind{
		github.Classic, github.FineGrained, github.OAuth, github.AppUser, github.AppInstallation,
		github.Refresh, github.OldStyle, github.Unknown, github.Password,
	} {
		entry, ok := tokenKinds[kind]
		if !ok || entry[2] == "" {
			t.Errorf("GitHub token kind %v has no advice", kind)
		}
		all = append(all, entry[2])
	}
	for _, advice := range all {
		low := strings.ToLower(advice)
		for _, word := range []string{"delete", "safe", "secure", "`", "$", " rm ", "--"} {
			if strings.Contains(low, word) {
				t.Errorf("advice contains %q: %s", word, advice)
			}
		}
		if !strings.HasSuffix(advice, ".") {
			t.Errorf("advice doesn't end with a full stop: %s", advice)
		}
		// Each one ends the old credential in some way, and says how.
		ends := false
		for _, word := range []string{"revoke", "sign out", "remove the old public key", "change the password"} {
			ends = ends || strings.Contains(low, word)
		}
		if !ends {
			t.Errorf("advice doesn't say how the old credential ends: %s", advice)
		}
	}
	// A fine-grained token isn't told to become a fine-grained token.
	if strings.Contains(tokenKinds[github.FineGrained][2], "replace it with a fine-grained token") {
		t.Errorf("a fine-grained token is told to become one")
	}
	// A token that ends within hours isn't told to move to a keychain.
	for _, kind := range []github.Kind{github.AppUser, github.AppInstallation} {
		if strings.Contains(tokenKinds[kind][2], "keychain") {
			t.Errorf("a token that lasts hours is told to move to a keychain")
		}
	}
}
