package text

import (
	"encoding/json"
	"io"

	"github.com/Allgoodok/credfall/internal/graph"
	"github.com/Allgoodok/credfall/internal/report"
)

// jsonReport is the machine-readable form of a report. It holds the same
// strings as the text, which are already clean, and no others.
type jsonReport struct {
	// Format is raised when a field changes its meaning or goes away.
	Format  int            `json:"format"`
	Summary graph.Analysis `json:"summary"`
	BestCut *jsonCut       `json:"best_cut"`
	Nodes   []graph.Node   `json:"nodes"`
	Edges   []graph.Edge   `json:"edges"`
	// Unreached are nodes in the graph that can't be reached from the
	// laptop: hosts behind a jump host that nothing here opens.
	Unreached     []graph.NodeID `json:"unreached"`
	HeldElsewhere []string       `json:"private_half_held_elsewhere"`
	Hardware      []string       `json:"hardware_keys"`
	NotUsable     []string       `json:"not_usable"`
	CouldntCheck  []string       `json:"couldnt_check"`
	Ignored       []string       `json:"ignored"`
	Checked       []string       `json:"checked"`
	Missing       []string       `json:"not_on_this_machine"`
	Shared        bool           `json:"names_replaced"`
	Note          string         `json:"note"`
}

type jsonCut struct {
	Credential graph.NodeID `json:"credential"`
	Label      string       `json:"label"`
	Protects   int          `json:"protects"`
	AtLeast    bool         `json:"at_least,omitempty"`
	Of         int          `json:"of"`
	Tied       int          `json:"tied,omitempty"`
	Advice     string       `json:"advice,omitempty"`
}

// list returns a list that is written as [] when empty, never as null.
func list[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}

// JSON writes a report as JSON. It always holds everything: --verbose
// changes nothing.
func JSON(w io.Writer, rep report.Report) error {
	out := jsonReport{
		Format:        1,
		Summary:       rep.Analysis,
		Nodes:         list(rep.Graph.Nodes),
		Edges:         list(rep.Graph.Edges),
		Unreached:     []graph.NodeID{},
		HeldElsewhere: list(rep.HeldElsewhere),
		Hardware:      list(rep.Hardware),
		NotUsable:     list(rep.NotUsable),
		CouldntCheck:  list(rep.CouldntCheck),
		Ignored:       list(rep.Ignored),
		Checked:       list(rep.Checked),
		Missing:       list(rep.Missing),
		Shared:        rep.Shared,
		Note:          Footer,
	}
	out.Summary.Cuts = list(out.Summary.Cuts)
	for _, n := range rep.Graph.Nodes {
		if !rep.Analysis.Reached[n.ID] {
			out.Unreached = append(out.Unreached, n.ID)
		}
	}
	if a := rep.Analysis; a.Best >= 0 {
		best := a.Cuts[a.Best]
		n := rep.Graph.Index()[best.Credential]
		out.BestCut = &jsonCut{Credential: n.ID, Label: n.Label, Protects: best.Protects, AtLeast: best.AtLeast, Of: a.Things, Tied: a.Tied, Advice: n.Advice}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	// The encoder escapes "<", ">" and "&", so a name can't turn into
	// markup if the result is ever put in a page.
	return enc.Encode(out)
}
