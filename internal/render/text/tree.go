package text

import (
	"sort"

	"github.com/Allgoodok/credfall/internal/graph"
	"github.com/Allgoodok/credfall/internal/report"
)

// item is one line of the tree under a credential.
type item struct {
	text string
	// unsure is true for a guess or an unknown.
	unsure bool
	// named is true when the line is a role or a server: a thing with a name,
	// whether or not it can be reached. Only these are held to the limit on
	// lines. A "?" is shown whenever the line above it is.
	named bool
	// counts is true for a named line that is the first to show its thing.
	// It uses up one place of the limit, and is counted when left out.
	counts bool
	// blocked is the step to a server that can't be reached, and nil for
	// every other line. Why it can't is worked out only for lines that are
	// printed.
	blocked *graph.Edge
	kids    []*item
}

// tree lays out what each credential opens.
type tree struct {
	g       *graph.Graph
	nodes   map[graph.NodeID]graph.Node
	reached map[graph.NodeID]bool
	// out lists the edges that start at a node. behind lists the hosts a
	// jump host leads to. into lists the edges that end at a node.
	out    map[graph.NodeID][]int
	behind map[graph.NodeID][]graph.NodeID
	into   map[graph.NodeID][]int
}

func newTree(g *graph.Graph, a graph.Analysis) *tree {
	t := &tree{
		g: g, nodes: g.Index(), reached: a.Reached,
		out: map[graph.NodeID][]int{}, behind: map[graph.NodeID][]graph.NodeID{}, into: map[graph.NodeID][]int{},
	}
	for i, e := range g.Edges {
		if e.Kind == graph.LeadsThrough {
			t.behind[e.From] = append(t.behind[e.From], e.To)
			continue
		}
		t.out[e.From] = append(t.out[e.From], i)
		t.into[e.To] = append(t.into[e.To], i)
	}
	return t
}

// lastNeed returns the last jump host on the way of an edge, or "".
func lastNeed(e graph.Edge) graph.NodeID {
	if len(e.Needs) == 0 {
		return ""
	}
	return e.Needs[len(e.Needs)-1]
}

// of returns the tree for one credential, and how many roles and servers
// were left out because the list was long enough: all of them, and those of
// them that can't be reached and so aren't counted.
//
// A host behind a jump host is shown under the jump host when this credential
// opens the jump host too. Each node is laid out once: a second way to it is
// one line that says so.
func (t *tree) of(cred graph.NodeID) (items []*item, more, moreBlocked int) {
	// direct holds the nodes this credential has an edge to.
	// own lists this credential's edges by where they end.
	direct := map[graph.NodeID]bool{}
	own := map[graph.NodeID][]int{}
	for _, i := range t.out[cred] {
		to := t.g.Edges[i].To
		direct[to] = true
		own[to] = append(own[to], i)
	}
	shown := map[int]bool{}
	seen := map[graph.NodeID]bool{cred: true}

	var walk func(n graph.NodeID) []*item
	add := func(out []*item, i int, own bool) []*item {
		e := t.g.Edges[i]
		shown[i] = true
		it := t.item(e, own)
		switch {
		case seen[e.To]:
			it.text += " (shown above)"
			it.counts = false
		case own:
			seen[e.To] = true
			it.kids = walk(e.To)
		default:
			// Listed once, however many of its jump hosts this credential opens.
			seen[e.To] = true
		}
		return append(out, it)
	}
	walk = func(n graph.NodeID) []*item {
		var out []*item
		for _, i := range t.out[n] {
			e := t.g.Edges[i]
			if last := lastNeed(e); n == cred && last != "" && direct[last] {
				// Shown under its last jump host.
				continue
			}
			out = add(out, i, true)
		}
		// The hosts behind a jump host. Each needs a key as well. If it is
		// this credential's, the host is listed under its last jump host.
		// If it is another's, the host is listed under every jump host this
		// credential opens, so that what the credential protects is in view.
		for _, to := range t.behind[n] {
			pick, mine := -1, false
			for _, i := range own[to] {
				if !shown[i] && lastNeed(t.g.Edges[i]) == n {
					pick, mine = i, true
					break
				}
			}
			if !mine {
				if direct[to] || seen[to] {
					continue
				}
				for _, i := range t.into[to] {
					if e := t.g.Edges[i]; e.From != cred && !shown[i] && needs(e, n) {
						pick = i
						break
					}
				}
			}
			if pick < 0 {
				continue
			}
			out = add(out, pick, mine)
		}
		return last(out)
	}
	items = walk(cred)
	// Anything not placed yet, such as two hosts that each jump through the
	// other, is listed at the top.
	for _, i := range t.out[cred] {
		if !shown[i] {
			items = add(items, i, true)
		}
	}

	left := report.MaxShown
	items = prune(last(items), &left, &more, &moreBlocked)
	t.explain(items)
	return items, more, moreBlocked
}

// last moves the servers that can't be reached to the end of a list, so
// that a long run of them can't push out the ones that count.
func last(items []*item) []*item {
	sort.SliceStable(items, func(i, j int) bool { return items[i].blocked == nil && items[j].blocked != nil })
	return items
}

// explain says, for each line about a server that can't be reached, which
// jump host stops it.
func (t *tree) explain(items []*item) {
	for _, it := range items {
		if it.blocked != nil {
			if name := t.blocker(*it.blocked); name != "" {
				it.text += ". Not counted: no usable key file on this laptop is set to open " + name
			} else {
				it.text += ". Not counted: its jump hosts can't be reached with the key files on this laptop"
			}
		}
		t.explain(it.kids)
	}
}

// needs reports whether an edge needs a node.
func needs(e graph.Edge, n graph.NodeID) bool {
	for _, need := range e.Needs {
		if need == n {
			return true
		}
	}
	return false
}

// blocker returns the name of the jump host that stops an edge: the first
// one on the way that no key file is set to open. When a jump host is
// itself behind another, the search goes on from there. It returns "" when
// no single host is to blame, as when two hosts jump through each other.
func (t *tree) blocker(e graph.Edge) string {
	seen := map[graph.NodeID]bool{}
	var find func(needs []graph.NodeID) string
	find = func(needs []graph.NodeID) string {
		for _, n := range needs {
			if t.reached[n] || seen[n] {
				continue
			}
			seen[n] = true
			if len(t.into[n]) == 0 {
				return t.nodes[n].Label
			}
			for _, i := range t.into[n] {
				if name := find(t.g.Edges[i].Needs); name != "" {
					return name
				}
			}
		}
		return ""
	}
	return find(e.Needs)
}

// item words one edge.
func (t *tree) item(e graph.Edge, own bool) *item {
	to := t.nodes[e.To]
	it := &item{}
	it.named = to.Type.Destination() && to.Type != graph.Unknown
	it.counts = it.named
	if to.Type == graph.Unknown {
		it.text, it.unsure = "?  "+e.Label, true
		return it
	}
	it.text = e.Label
	if !own {
		// The step is another credential's. This one only leads up to it.
		it.text = "leads on to " + to.Label + ", with " + t.nodes[e.From].Label
	}
	it.text += " (" + e.Confidence.String()
	if src := report.SourceText(e.Source); src != "" {
		it.text += ": " + src
	}
	it.text += ")"
	it.unsure = e.Confidence == graph.Guessed
	for _, c := range e.Conditions {
		it.text += ". " + c
	}
	if to.Type.Destination() && !t.reached[e.To] {
		it.unsure, it.blocked = true, &e
	}
	return it
}

// prune keeps the roles and servers up to the limit and counts the ones
// that are dropped. What hangs under a dropped line goes with it. Every
// other line is kept: a "?" under a line that is shown, and a pattern.
func prune(items []*item, left, more, moreBlocked *int) []*item {
	var kept []*item
	for _, it := range items {
		if it.named && *left == 0 {
			count(it, more, moreBlocked)
			continue
		}
		if it.counts {
			*left--
		}
		it.kids = prune(it.kids, left, more, moreBlocked)
		kept = append(kept, it)
	}
	return kept
}

func count(it *item, more, moreBlocked *int) {
	if it.counts {
		*more++
		if it.blocked != nil {
			*moreBlocked++
		}
	}
	for _, k := range it.kids {
		count(k, more, moreBlocked)
	}
}
