package demo_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Allgoodok/credfall/internal/demo"
	"github.com/Allgoodok/credfall/internal/report"
	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/scan/finders"
	"github.com/Allgoodok/credfall/internal/testhome"
)

// Acme exists twice: as an invented home directory with keys made when the
// test runs, and as the graph written out by hand that the demo shows. A scan
// of the first gives the second, once the three values that come from the
// key files are swapped for the demo's fixed ones.
func TestScanOfAcmeGivesTheDemo(t *testing.T) {
	a := testhome.NewAcme(t)
	res := finders.Run(scan.Home{Dir: a.Dir, Env: map[string]string{}, Confined: true}, time.Now())
	got := report.Build(res)

	masked := a.KeyID[:4] + "…" + a.KeyID[len(a.KeyID)-4:]
	swap := strings.NewReplacer(masked, demo.KeyID, a.Unlocked.Fingerprint, demo.Unlocked, a.Locked.Fingerprint, demo.Locked)
	for i := range got.Graph.Nodes {
		n := &got.Graph.Nodes[i]
		n.Label = swap.Replace(n.Label)
		for j := range n.Details {
			n.Details[j].Text = swap.Replace(n.Details[j].Text)
		}
	}

	want := demo.Report()
	if len(got.Graph.Nodes) != len(want.Graph.Nodes) {
		t.Fatalf("the scan has %d nodes, the demo %d", len(got.Graph.Nodes), len(want.Graph.Nodes))
	}
	for i, n := range want.Graph.Nodes {
		if !reflect.DeepEqual(got.Graph.Nodes[i], n) {
			t.Errorf("node %d:\n scan %+v\n demo %+v", i, got.Graph.Nodes[i], n)
		}
	}
	if len(got.Graph.Edges) != len(want.Graph.Edges) {
		t.Fatalf("the scan has %d edges, the demo %d", len(got.Graph.Edges), len(want.Graph.Edges))
	}
	for i, e := range want.Graph.Edges {
		if !reflect.DeepEqual(got.Graph.Edges[i], e) {
			t.Errorf("edge %d:\n scan %+v\n demo %+v", i, got.Graph.Edges[i], e)
		}
	}
	if !reflect.DeepEqual(got.Analysis, want.Analysis) {
		t.Errorf("the reach and the best cut differ:\n scan %+v\n demo %+v", got.Analysis, want.Analysis)
	}
	// Everything else in the result, too.
	got.Graph, got.Analysis = want.Graph, want.Analysis
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the lists differ:\n scan %+v\n demo %+v", got, want)
	}

	// The result the spec gives for Acme: 4 keys, at least 12 things, and
	// the "ci" key as the best cut with 7.
	an := want.Analysis
	if an.Credentials != 4 || an.Things != 12 || !an.AtLeast || an.Best < 0 || an.Cuts[an.Best].Credential != "aws-key-1" || an.Cuts[an.Best].Protects != 7 {
		t.Errorf("the demo's result is not the one worked out by hand: %+v", an)
	}
}
