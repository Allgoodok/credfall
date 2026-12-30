package text_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/render/text"
	"github.com/Allgoodok/credfall/internal/render/web"
	"github.com/Allgoodok/credfall/internal/report"
	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/scan/finders"
	"github.com/Allgoodok/credfall/internal/share"
	"github.com/Allgoodok/credfall/internal/testhome"
)

// Whatever an SSH config holds, the whole way from the file to the output
// never panics or stalls, writes no control character, gives valid JSON, and
// keeps the same totals when the names are replaced.
func FuzzConfigToOutput(f *testing.F) {
	for _, seed := range []string{
		"", "Host a\n  HostName b\n  User c\n  IdentityFile ~/.ssh/k\n",
		"Host a\n  ProxyJump b\n  IdentityFile ~/.ssh/k\nHost b\n  ProxyJump a\n  IdentityFile ~/.ssh/k\n",
		"Host a\n  ProxyJump a\nHost b\n  ProxyJump a,c,a\n  IdentityFile ~/.ssh/k\n",
		"Host *\n  IdentityFile ~/.ssh/k\n  ProxyJump j\nHost github.com gh\n  User git\nHost *.x !y.x\n  IdentityFile ~/.ssh/id_ed25519\n",
		"Host a A\n  HostName W\n  Port 22\nHost b\n  HostName w\n  ProxyJump a\n  IdentityFile ~/.ssh/k\n  IdentityFile ~/.ssh/id_ed25519\n",
		"Host \x1b[31m\x07<b>\n  HostName %h.\u202e\n  User \x9b\n  ProxyJump u@[::1]:22,ssh://x@y:1\n  IdentityFile ~/.ssh/k\n",
		"Host a\n  HostName 10.0.0.5\n  ProxyJump j1\n  IdentityFile ~/.ssh/k\nHost b\n  HostName 10.0.0.5\n  ProxyJump j2,j3\n  IdentityFile ~/.ssh/id_ed25519\nHost j1 j2\n  IdentityFile ~/.ssh/k\n",
		"Host x.github.com\n  HostName github.com\n  IdentityFile ~/.ssh/k\nHost y.github.com\n  ProxyCommand nc %h %p\n  IdentityFile ~/.ssh/k\nHost z\n  ProxyJump %r-j\n  IdentityFile ~/.ssh/k\n",
		"Match host a\n  IdentityFile ~/.ssh/k\nMatch all\n  IdentityFile ~/.ssh/k\n",
	} {
		f.Add([]byte(seed))
	}
	h := testhome.New(f)
	h.Write(".ssh/k", testhome.Ed25519(f).OpenSSH(f))
	h.Write(".ssh/id_ed25519", testhome.Ed25519(f).OpenSSHLocked(f))
	config := filepath.Join(h.Dir, ".ssh", "config")

	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(config, data, 0o600); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		res := finders.Run(scan.Home{Dir: h.Dir, Env: map[string]string{}, Confined: true}, now)
		rep := report.Build(res)
		shared := report.Replaced(rep, report.Build(share.Apply(res)))
		var plain, replaced, coloured, js bytes.Buffer
		text.Print(&plain, rep, text.Options{Verbose: true})
		text.Print(&replaced, shared, text.Options{Verbose: true})
		text.Print(&coloured, rep, text.Options{Verbose: true, Color: true})
		if err := text.JSON(&js, rep); err != nil {
			t.Fatal(err)
		}
		page, err := web.Data(rep, web.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Fatalf("took %s", took)
		}

		for _, r := range plain.String() + replaced.String() + js.String() + string(page) {
			if (r < 0x20 && r != '\n') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
				t.Fatalf("control character %U in the output", r)
			}
		}
		if stripped := colourCode.ReplaceAllString(coloured.String(), ""); stripped != plain.String() {
			t.Fatalf("the coloured result differs from the plain one")
		}
		if !json.Valid(js.Bytes()) {
			t.Fatalf("the JSON is not valid")
		}

		// Two keys are always found. Each opens something, and neither can
		// protect more than there is.
		a := rep.Analysis
		if a.Credentials != 2 || len(a.Cuts) != 2 {
			t.Fatalf("%d credentials", a.Credentials)
		}
		for _, c := range a.Cuts {
			if c.Opens == 0 || c.Protects > a.Things || c.Opens > a.Things || (c.Redundant && c.Protects != 0) {
				t.Fatalf("cut %+v with %d things", c, a.Things)
			}
		}
		if a.Things == 0 || (a.Best >= 0 && a.Cuts[a.Best].Protects == 0) {
			t.Fatalf("things %d, best %d", a.Things, a.Best)
		}

		// The picture draws no node twice, holds no markup, and fades for
		// each key exactly as many things as the count says it protects.
		var pic struct {
			Nodes []struct{ ID, Type string }
			Cuts  map[string]struct{ Falls []string }
		}
		if err := json.Unmarshal(page, &pic); err != nil {
			t.Fatalf("the picture's data is not valid: %v", err)
		}
		if bytes.ContainsAny(page, "<>&") {
			t.Fatalf("the picture's data holds markup")
		}
		types := map[string]string{}
		for _, n := range pic.Nodes {
			if types[n.ID] != "" {
				t.Fatalf("the picture draws %s twice", n.ID)
			}
			types[n.ID] = n.Type
		}
		// Everything that can be reached is drawn. A jump host that no key
		// opens is not.
		for id := range a.Reached {
			if types[string(id)] == "" {
				t.Fatalf("the picture leaves out %s, which can be reached", id)
			}
		}
		for _, c := range a.Cuts {
			fades := 0
			for _, id := range pic.Cuts[string(c.Credential)].Falls {
				switch types[id] {
				case "role", "host", "repo", "store", "unknown":
					fades++
				}
			}
			if fades != c.Protects {
				t.Fatalf("cutting %s fades %d things in the picture, and protects %d by the count", c.Credential, fades, c.Protects)
			}
		}

		// Replacing the names changes no number and moves no line.
		b := shared.Analysis
		if a.Things != b.Things || a.LeadFurther != b.LeadFurther || a.AtLeast != b.AtLeast || len(rep.Graph.Nodes) != len(shared.Graph.Nodes) || len(rep.Graph.Edges) != len(shared.Graph.Edges) {
			t.Fatalf("the totals change with --share: %+v and %+v", a, b)
		}
		if a.Best != b.Best || a.Tied != b.Tied {
			t.Fatalf("the best cut changes with --share: %d and %d", a.Best, b.Best)
		}
		for i := range a.Cuts {
			if a.Cuts[i].Credential != b.Cuts[i].Credential || a.Cuts[i].Protects != b.Cuts[i].Protects || a.Cuts[i].Opens != b.Cuts[i].Opens {
				t.Fatalf("a cut changes with --share: %+v and %+v", a.Cuts[i], b.Cuts[i])
			}
		}
		// The shared result has one more line: the note that says so.
		if strings.Count(plain.String(), "\n")+1 != strings.Count(replaced.String(), "\n") {
			t.Fatalf("the number of lines changes with --share")
		}
	})
}
