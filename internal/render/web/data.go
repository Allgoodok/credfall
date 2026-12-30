// Package web shows a report as a picture in the browser, served from memory
// to this laptop only.
//
// What is drawn, what each cut fades and every sentence are decided here, in
// Go, where tests can check them. The page does the layout and nothing else.
package web

import (
	"encoding/json"
	"fmt"

	"github.com/Allgoodok/credfall/internal/graph"
	"github.com/Allgoodok/credfall/internal/report"
)

// GroupOver is the number of nodes above which things of one type under one
// parent are drawn as one box, which opens on a click.
const GroupOver = 40

// groupFrom is how many things of one type under one parent make a group.
const groupFrom = 3

// Footers. The page is fetched over a connection inside the laptop, so it
// never says that no connection was made.
const (
	FooterLocal  = "Served from this laptop to this browser only. Nothing left the laptop. No key values are shown or saved."
	FooterShared = "credfall, names replaced"
	DemoBanner   = "Demo: Acme Robotics, an invented company. Nothing on this laptop was read."
)

// Options say how a report is shown.
type Options struct {
	// Demo marks the result as the invented company's.
	Demo bool
	// TeamLink is the address of the page about the team version. The
	// footer links to it when it is set. Nothing is sent unless it is
	// clicked.
	TeamLink string
}

// page is everything the page gets. Every string in it is fit to show: it
// comes from a report, whose strings are clean, or from this file.
type page struct {
	Headline string `json:"headline"`
	Subline  string `json:"subline"`
	Banner   string `json:"banner,omitempty"`
	// Best is the credential the button cuts, or "".
	Best   string           `json:"best,omitempty"`
	Nodes  []node           `json:"nodes"`
	Lines  []line           `json:"lines"`
	Cuts   map[string]cut   `json:"cuts"`
	Groups map[string]group `json:"groups"`
	Notes  []string         `json:"notes"`
	Footer string           `json:"footer"`
	Team   string           `json:"team,omitempty"`
}

type node struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
	// About is what a click on the node shows.
	About []string `json:"about"`
	// Parent is the node this one is drawn under, and Column how far right.
	Parent string `json:"parent,omitempty"`
	Column int    `json:"column"`
	// Group is the group the node is folded into while that is closed.
	Group string `json:"group,omitempty"`
	// Unreached is true for a server that can't be reached and isn't counted.
	Unreached bool `json:"unreached,omitempty"`
	Locked    bool `json:"locked,omitempty"`
}

type line struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Style is solid, dashed or dotted, and Thick marks a verified link.
	Style string `json:"style"`
	Thick bool   `json:"thick,omitempty"`
	// About is what a click on the line shows: the step, how it is known
	// and where it was read.
	About []string `json:"about"`
	// Needs are the nodes the step needs besides its two ends. The line
	// fades when any of them does.
	Needs []string `json:"needs,omitempty"`
}

type cut struct {
	// Falls are the nodes that can't be reached without the credential.
	Falls []string `json:"falls"`
	// Says is the sentence shown while the credential is cut.
	Says   string `json:"says"`
	Advice string `json:"advice,omitempty"`
}

type group struct {
	Label  string `json:"label"`
	Parent string `json:"parent"`
	// Unreached is true for a group of servers that can't be reached and
	// aren't counted. Such servers are never folded in with ones that are.
	Unreached bool `json:"unreached,omitempty"`
}

// Data returns what the page shows for a report, as JSON. The encoder
// escapes "<", ">" and "&", and the page writes every string as text, never
// as markup.
func Data(rep report.Report, opts Options) ([]byte, error) {
	return json.Marshal(build(rep, opts))
}

// things words a count of things, with "at least" when it holds an unknown.
func things(n int, atLeast bool) string {
	if atLeast {
		return fmt.Sprintf("at least %d", n)
	}
	return fmt.Sprint(n)
}

// styleOf says how a link of some confidence is drawn.
func styleOf(c graph.Confidence) (style string, thick bool) {
	switch c {
	case graph.Guessed:
		return "dotted", false
	case graph.Configured:
		return "dashed", false
	case graph.Verified:
		return "solid", true
	}
	return "solid", false
}

// about words a link the way the text result does: the step, then how it is
// known and where it was read, then what else it needs.
func about(e graph.Edge, says string) string {
	out := says + " (" + e.Confidence.String()
	if src := report.SourceText(e.Source); src != "" {
		out += ": " + src
	}
	out += ")"
	for _, c := range e.Conditions {
		out += ". " + c
	}
	return out
}

func lastNeed(e graph.Edge) graph.NodeID {
	if len(e.Needs) == 0 {
		return ""
	}
	return e.Needs[len(e.Needs)-1]
}

func build(rep report.Report, opts Options) page {
	g, a := rep.Graph, rep.Analysis
	nodes := g.Index()
	p := page{Nodes: []node{}, Lines: []line{}, Cuts: map[string]cut{}, Groups: map[string]group{}, Notes: []string{}, Team: opts.TeamLink}

	p.Footer = FooterLocal
	if rep.Shared {
		p.Footer = FooterShared + ". " + FooterLocal
	}
	if opts.Demo {
		p.Banner = DemoBanner
	}

	// The header.
	switch {
	case a.Credentials == 0:
		p.Headline = report.NothingFound
	default:
		fall := "things fall"
		if a.Things == 1 {
			fall = "thing falls"
		}
		count := fmt.Sprint(a.Things)
		if a.AtLeast {
			count = "At least " + count
		}
		p.Headline = fmt.Sprintf("%s. %s %s.", report.Plural(a.Credentials, "key"), count, fall)
	}
	switch {
	case a.Best >= 0:
		best := a.Cuts[a.Best]
		p.Best = string(best.Credential)
		verb := "are"
		if best.Protects == 1 {
			verb = "is"
		}
		p.Subline = fmt.Sprintf("Cut one and %s %s protected.", things(best.Protects, best.AtLeast), verb)
		switch a.Tied {
		case 0:
		case 1:
			p.Subline += " 1 other key protects as many."
		default:
			p.Subline += fmt.Sprintf(" %d other keys protect as many.", a.Tied)
		}
	case a.Things > 0:
		p.Subline = "No single cut: each thing is opened by more than one key."
	}

	// What each cut fades and says.
	falls := g.Falls()
	for _, c := range a.Cuts {
		n := nodes[c.Credential]
		list := []string{}
		for _, id := range falls[c.Credential] {
			list = append(list, string(id))
		}
		says := report.Redundant
		if c.Protects > 0 {
			says = fmt.Sprintf("Without it, %s of the %d things can't be reached.", things(c.Protects, c.AtLeast), a.Things)
			if a.Things == 1 {
				says = "Without it, the 1 thing can't be reached."
			}
		}
		p.Cuts[string(c.Credential)] = cut{Falls: list, Says: n.Label + ". " + says, Advice: n.Advice}
	}

	// The lines. Every link is drawn, with one exception: a server behind a
	// jump host that the same key opens. There the line from the jump host
	// stands for the step, as the text lists the server under the jump host.
	direct := map[[2]graph.NodeID]bool{}
	for _, e := range g.Edges {
		if e.Kind != graph.LeadsThrough {
			direct[[2]graph.NodeID{e.From, e.To}] = true
		}
	}
	// behind holds, for each line from a jump host, the steps it stands for.
	// lastJump holds each pair of a server and the last jump host on a way
	// to it.
	//
	// A jump host that can't be reached leads nowhere: no line is drawn from
	// it, and the line from the key stays. So servers that are set to jump
	// through each other are each drawn under their key, as not counted.
	behind := map[[2]graph.NodeID][]graph.Edge{}
	lastJump := map[[2]graph.NodeID]bool{}
	hidden := map[int]bool{}
	for i, e := range g.Edges {
		if e.Kind == graph.LeadsThrough {
			hidden[i] = !a.Reached[e.From]
			continue
		}
		last := lastNeed(e)
		if last == "" || !a.Reached[last] {
			continue
		}
		key := [2]graph.NodeID{last, e.To}
		lastJump[key] = true
		if direct[[2]graph.NodeID{e.From, last}] {
			behind[key] = append(behind[key], e)
			hidden[i] = true
		}
	}
	// out lists, for each node, the lines that start there, in graph order.
	// claims marks the lines that may place the node they end at: a step
	// with no jump host, and the line from a server's last jump host.
	//
	// Two ways from one node to another are one line, which says both. It is
	// drawn as the surer of the two, since either is enough.
	out := map[graph.NodeID][]int{}
	var claims []bool
	var sure []graph.Confidence
	at := map[[2]graph.NodeID]int{}
	for i, e := range g.Edges {
		if hidden[i] {
			continue
		}
		l := line{From: string(e.From), To: string(e.To), About: []string{}}
		weakest := e.Confidence
		for _, n := range e.Needs {
			l.Needs = append(l.Needs, string(n))
		}
		claim := len(e.Needs) == 0
		switch {
		case e.Kind == graph.Holds:
			l.About = append(l.About, about(e, "This laptop holds "+nodes[e.To].Label))
		case e.Kind == graph.LeadsThrough:
			pair := [2]graph.NodeID{e.From, e.To}
			claim = lastJump[pair]
			for _, s := range behind[pair] {
				l.About = append(l.About, about(s, nodes[s.From].Label+" "+s.Label))
				// The line is as sure as the weakest step it stands for.
				weakest = min(weakest, s.Confidence)
			}
			l.About = append(l.About, about(e, nodes[e.To].Label+" is reached through "+nodes[e.From].Label))
		case nodes[e.To].Type == graph.Unknown:
			l.About = append(l.About, nodes[e.From].Label+" → ?  "+e.Label)
		default:
			l.About = append(l.About, about(e, nodes[e.From].Label+" "+e.Label))
		}
		pair := [2]graph.NodeID{e.From, e.To}
		if j, ok := at[pair]; ok {
			// A second way between the same two nodes.
			was := &p.Lines[j]
			was.About = append(was.About, l.About...)
			was.Needs = nil
			sure[j] = max(sure[j], weakest)
			was.Style, was.Thick = styleOf(sure[j])
			claims[j] = claims[j] || claim
			continue
		}
		at[pair] = len(p.Lines)
		l.Style, l.Thick = styleOf(weakest)
		out[e.From] = append(out[e.From], len(p.Lines))
		p.Lines = append(p.Lines, l)
		claims = append(claims, claim)
		sure = append(sure, weakest)
	}

	// The tree: each node is drawn under the first node that leads to it,
	// one column further right. A server behind jump hosts goes under the
	// last of them, as in the text. Whatever is left then goes under any
	// node with a line to it.
	//
	// A node that no line leads to is left out: a jump host that no key
	// file here opens. The server behind it is drawn under its key, marked
	// as not counted, and the line to it names the jump host.
	parent := map[graph.NodeID]graph.NodeID{}
	column := map[graph.NodeID]int{}
	var order []graph.NodeID
	seen := map[graph.NodeID]bool{}
	var walk func(id graph.NodeID, col int)
	walk = func(id graph.NodeID, col int) {
		seen[id] = true
		column[id] = col
		order = append(order, id)
		for _, i := range out[id] {
			if to := graph.NodeID(p.Lines[i].To); !seen[to] && claims[i] {
				parent[to] = id
				walk(to, col+1)
			}
		}
	}
	for _, n := range g.Nodes {
		if n.Type == graph.Machine && !seen[n.ID] {
			walk(n.ID, 0)
		}
	}
	for next := 0; next < len(order); next++ {
		id := order[next]
		for _, i := range out[id] {
			if to := graph.NodeID(p.Lines[i].To); !seen[to] {
				parent[to] = id
				walk(to, column[id]+1)
			}
		}
	}
	kept := p.Lines[:0]
	for _, l := range p.Lines {
		if seen[graph.NodeID(l.From)] && seen[graph.NodeID(l.To)] {
			kept = append(kept, l)
		}
	}
	p.Lines = kept

	// Unknowns stand in one column at the far right. The page works out
	// where that is from the boxes it shows, so that a closed group leaves
	// no empty columns. Here an unknown only gets a column past all others.
	last := 1
	for id, col := range column {
		if nodes[id].Type != graph.Unknown && col > last {
			last = col
		}
	}

	// Groups, for a picture with many nodes.
	groupOf := map[graph.NodeID]string{}
	if len(g.Nodes) > GroupOver {
		type key struct {
			parent graph.NodeID
			t      graph.NodeType
			// Servers that aren't counted are folded apart from those
			// that are, so that a box never mixes the two.
			unreached bool
		}
		members := map[key][]graph.NodeID{}
		var keys []key
		for _, id := range order {
			n := nodes[id]
			par, ok := parent[id]
			if !ok || n.Type == graph.Unknown || !n.Type.Destination() {
				continue
			}
			k := key{par, n.Type, !a.Reached[id]}
			if members[k] == nil {
				keys = append(keys, k)
			}
			members[k] = append(members[k], id)
		}
		for _, k := range keys {
			if len(members[k]) < groupFrom {
				continue
			}
			id := fmt.Sprintf("group-%d", len(p.Groups)+1)
			p.Groups[id] = group{Label: groupLabel(len(members[k]), k.t), Parent: string(k.parent), Unreached: k.unreached}
			for _, m := range members[k] {
				groupOf[m] = id
			}
		}
	}

	for _, id := range order {
		n := nodes[id]
		pn := node{ID: string(id), Type: n.Type.String(), Label: n.Label, About: []string{n.Label}, Parent: string(parent[id]), Column: column[id], Group: groupOf[id], Locked: n.Locked}
		if n.Type == graph.Unknown {
			pn.Column = last + 1
		}
		for _, d := range n.Details {
			pn.About = append(pn.About, d.Text)
		}
		switch {
		case n.Type == graph.Pattern:
			pn.About = append(pn.About, "Not counted: nobody can say how many servers that is.")
		case n.Type.Destination() && !a.Reached[id]:
			pn.Unreached = true
			pn.About = append(pn.About, "Not counted: it can't be reached with the key files on this laptop.")
		}
		p.Nodes = append(p.Nodes, pn)
	}

	// What the picture leaves out, in a sentence each. The text result
	// lists them.
	var unknown []string
	for _, c := range a.Cuts {
		if c.UnknownOnly {
			unknown = append(unknown, nodes[c.Credential].Label)
		}
	}
	if n := len(unknown); n > 0 {
		verb := "keys have"
		if n == 1 {
			verb = "key has"
		}
		p.Notes = append(p.Notes, fmt.Sprintf("%d %s unknown reach and may matter more than this shows.", n, verb))
	}
	if n := len(rep.HeldElsewhere); n > 0 {
		p.Notes = append(p.Notes, fmt.Sprintf("%s where the private half of the key is not in a file here.", report.Plural(n, "use of a key", "uses of a key")))
	}
	if n := len(rep.Hardware); n > 0 {
		p.Notes = append(p.Notes, fmt.Sprintf("%s, useless without the physical key, not drawn.", report.Plural(n, "hardware key")))
	}
	if n := len(rep.NotUsable); n > 0 {
		p.Notes = append(p.Notes, fmt.Sprintf("%s that can't work, not drawn.", report.Plural(n, "key or sign-in", "keys or sign-ins")))
	}
	if n := len(rep.CouldntCheck); n > 0 {
		p.Notes = append(p.Notes, fmt.Sprintf("%s that couldn't be checked.", report.Plural(n, "thing")))
	}
	if len(p.Notes) > 0 && !opts.Demo {
		p.Notes = append(p.Notes, `Run "credfall" in the terminal for the full list.`)
	}
	return p
}

// groupLabel names a group, as in "12 roles".
func groupLabel(n int, t graph.NodeType) string {
	switch t {
	case graph.Role:
		return report.Plural(n, "role")
	case graph.Host:
		return report.Plural(n, "server")
	case graph.Repo:
		return report.Plural(n, "repository", "repositories")
	case graph.Store:
		return report.Plural(n, "store of secrets", "stores of secrets")
	}
	return report.Plural(n, "thing")
}
