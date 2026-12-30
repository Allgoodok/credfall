package text_test

import (
	"bytes"
	"fmt"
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

// A small file can't make the scan slow or its result huge. Each config
// here is built to make as many links as it can.
func TestHostileConfigStaysSmall(t *testing.T) {
	var names []string
	for i := 0; i < 1000; i++ {
		names = append(names, fmt.Sprintf("j%d", i))
	}
	var chain, dense strings.Builder
	// Every host jumps through all the hosts listed after it.
	for i := 600; i > 0; i-- {
		var before []string
		for j := 1; j < i; j++ {
			before = append(before, fmt.Sprintf("c%d", j))
		}
		fmt.Fprintf(&chain, "Host c%d\n  IdentityFile ~/.ssh/k0\n", i)
		if len(before) > 0 {
			fmt.Fprintf(&chain, "  ProxyJump %s\n", strings.Join(before, ","))
		}
	}
	// Forty keys, each offered to 1,500 hosts that each jump through 16.
	dense.WriteString("Host *\n")
	for k := 0; k < 40; k++ {
		fmt.Fprintf(&dense, "  IdentityFile ~/.ssh/k%d\n", k)
	}
	for i := 1500; i > 0; i-- {
		var before []string
		for j := i - 1; j > 0 && j >= i-16; j-- {
			before = append(before, fmt.Sprintf("d%d", j))
		}
		fmt.Fprintf(&dense, "Host d%d\n", i)
		if len(before) > 0 {
			fmt.Fprintf(&dense, "  ProxyJump %s\n", strings.Join(before, ","))
		}
	}
	var tokens strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&tokens, "https://u%d:%s@github.com\n", i, testhome.GitHubToken(t, "ghp_"))
	}

	for name, c := range map[string]struct{ config, want string }{
		"one line names a thousand jump hosts for every host": {"Host *\n  IdentityFile ~/.ssh/k0\n  ProxyJump " + strings.Join(names, ",") + "\nHost a b c\n", "opens a through j0, then j1,"},
		"each host jumps through all the others":              {chain.String(), " through c1, then c2"},
		"many keys, many hosts, many jumps":                   {dense.String(), " through d"},
	} {
		config := c.config
		h := testhome.New(t)
		for k := 0; k < 40; k++ {
			h.Write(fmt.Sprintf(".ssh/k%d", k), testhome.Ed25519(t).OpenSSH(t))
		}
		h.Write(".ssh/config", []byte(config))
		h.Write(".git-credentials", []byte(tokens.String()))

		start := time.Now()
		res := finders.Run(scan.Home{Dir: h.Dir, Env: map[string]string{}, Confined: true}, now)
		rep := report.Build(res)
		shared := report.Replaced(rep, report.Build(share.Apply(res)))
		var out, js bytes.Buffer
		text.Print(&out, rep, text.Options{Verbose: true})
		text.Print(&out, shared, text.Options{Verbose: true})
		if err := text.JSON(&js, rep); err != nil {
			t.Fatal(err)
		}
		// The picture's data, too.
		page, err := web.Data(rep, web.Options{})
		if err != nil {
			t.Fatal(err)
		}
		took := time.Since(start)
		// The config was read, and not skipped for its size.
		if !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: the output lacks %q", name, c.want)
		}
		t.Logf("%s: %s, %d nodes, %d edges, %d bytes of text, %d of JSON, %d for the picture", name, took.Round(time.Millisecond), len(rep.Graph.Nodes), len(rep.Graph.Edges), out.Len(), js.Len(), len(page))
		// The run without the race detector checks the time.
		if took > 20*time.Second && !slow {
			t.Errorf("%s: took %s", name, took)
		}
		if len(rep.Graph.Edges) > 200_000 || js.Len() > 64<<20 || len(page) > 64<<20 {
			t.Errorf("%s: %d edges, %d bytes of JSON, %d for the picture", name, len(rep.Graph.Edges), js.Len(), len(page))
		}
	}
}
