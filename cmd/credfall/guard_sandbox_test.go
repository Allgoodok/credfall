//go:build sandbox

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Allgoodok/credfall/internal/testhome"
)

// A build with the sandbox tag refuses to scan without --home. HOME points at
// an invented home here, so even a broken guard would read nothing real.
func TestSandboxBuildRequiresHome(t *testing.T) {
	k := testhome.Ed25519(t)
	h := testhome.New(t)
	h.Write(".ssh/id_ed25519", k.OpenSSH(t))

	for _, args := range [][]string{{}, {"scan"}, {"scan", "--verbose"}, {"--verbose"}, {"map", "--no-open"}, {"map", "--no-open", "--share"}} {
		var out, errOut bytes.Buffer
		code := run(args, map[string]string{"HOME": h.Dir}, &out, &errOut)
		if code != exitUsage {
			t.Errorf("credfall %q exited with %d, want %d", args, code, exitUsage)
		}
		if out.Len() != 0 || strings.Contains(errOut.String(), k.Fingerprint) {
			t.Errorf("credfall %q scanned without --home:\n%s", args, out.String())
		}
	}
}
