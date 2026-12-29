package ssh

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/scan"
)

// The config reader never panics or stalls, whatever the file holds, and
// never runs anything.
func FuzzConfig(f *testing.F) {
	for _, seed := range []string{
		"", "Host a\n  HostName b\n  User c\n  IdentityFile ~/.ssh/k\n", "Host *\n  ProxyJump a,b\n",
		"Include config\nInclude *\nInclude ~/.ssh/*\n", "Match exec \"x\"\nMatch all\nHost !a *\n",
		"Host a b c\nProxyJump ssh://u@[::1]:22,x@y:1\nIdentityFile %d/%h/%r/%u/%%/%C\n",
		"Host=\"a b\" 'c\n\tIdentityFile=\"~/x\n", "host \x00\xff\x1b[31m\nhostname %h%h%%h\n", "Host ?*?*?*?*?*?*a\nHost aaaaaaaaaaaaaaaaaaaaaaaab\n",
		strings.Repeat("Include config\n", 30), "IdentityFile ~\nIdentityFile ~/\nIdentityFile ~x\nIdentityFile ${X}\nIdentityFile /\n",
	} {
		f.Add([]byte(seed))
	}
	dir := f.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "extra"), []byte("Host extra\n  User u\n"), 0o600); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(filepath.Join(sshDir, "config"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		r := scan.NewReader(scan.Home{Dir: dir, Env: map[string]string{}, Confined: true})
		start := time.Now()
		res := Find(r)
		if took := time.Since(start); took > 5*time.Second {
			t.Fatalf("the scan took %s", took)
		}
		if len(res.Hosts) > maxHosts {
			t.Fatalf("%d hosts", len(res.Hosts))
		}
		for _, h := range res.Hosts {
			for _, k := range h.Keys {
				if !r.Allowed(k.File) {
					t.Fatalf("a key outside the home directory was linked")
				}
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("the home directory was changed")
		}
		for _, line := range strings.Split(string(data), "\n") {
			key, args := splitLine(line)
			if key != strings.ToLower(key) {
				t.Fatalf("keyword %q is not lower case", key)
			}
			if len(args) > 0 {
				matchHost(args, args[0])
				jumpHosts(args[0])
			}
		}
	})
}
