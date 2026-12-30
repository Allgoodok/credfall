// Package report turns what the finders found into the result that is shown:
// the graph, its best cut, and the lists around them.
//
// All the wording is here, and every string in a report is fit to show: each
// name and path goes through package clean on its way in. The packages that
// print a report add nothing of their own but layout.
package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/Allgoodok/credfall/internal/clean"
	"github.com/Allgoodok/credfall/internal/graph"
	"github.com/Allgoodok/credfall/internal/scan/finders"
	sshscan "github.com/Allgoodok/credfall/internal/scan/ssh"
)

// Footer ends every result.
const Footer = "No connections were made. No key values are shown or saved."

// SharedNote is added to a result whose names were replaced for sharing.
const SharedNote = "Names, paths, account numbers and fingerprints are replaced by placeholders (--share)."

// NothingFound is the first line when there is no credential. It never says
// the user is safe: only what was looked for, and that it wasn't found.
const NothingFound = "No usable AWS, GitHub or SSH keys found in the standard places."

// Redundant is said of a credential that opens only what another one opens.
const Redundant = "Removing this alone doesn't help: other keys open the same things."

// The headings credentials are listed under, in order.
const (
	GroupAWS    = "AWS"
	GroupGitHub = "GITHUB"
	GroupSSH    = "SSH"
)

// Groups lists the headings in the order they are shown.
var Groups = []string{GroupAWS, GroupGitHub, GroupSSH}

// MaxShown is how many roles or servers are listed under one credential
// before the rest are only counted. A "?" doesn't use up a place.
const MaxShown = 10

// Replaced returns the report built after the names were replaced, with
// the best cut of the report built from the real names. A tie is broken by
// name in the end, and a placeholder sorts differently, so without this a
// shared result could point at another credential than the real one.
func Replaced(real, replaced Report) Report {
	replaced.Shared = true
	a, b := real.Analysis, replaced.Analysis
	if len(a.Cuts) != len(b.Cuts) || a.Best >= len(b.Cuts) {
		return replaced
	}
	for i := range a.Cuts {
		if a.Cuts[i].Credential != b.Cuts[i].Credential || a.Cuts[i].Protects != b.Cuts[i].Protects {
			return replaced
		}
	}
	replaced.Analysis.Best = a.Best
	return replaced
}

// Report is one result, ready to show.
type Report struct {
	Graph    graph.Graph
	Analysis graph.Analysis

	// HeldElsewhere are hosts whose key is only a public half here.
	HeldElsewhere []string
	// Hardware are handles for hardware keys. They are not credentials.
	Hardware []string
	// NotUsable are keys and sign-ins that can't work.
	NotUsable []string
	// CouldntCheck is everything the scan could not look into.
	CouldntCheck []string
	// Ignored says what was left out as harmless.
	Ignored []string
	// Checked and Missing are the standard places, read and not there.
	Checked []string
	Missing []string
	// Shared is true when names were replaced before the report was built.
	Shared bool
}

// Build makes the report for what the finders found.
func Build(res finders.Results) Report {
	b := &builder{
		res:      res,
		count:    map[string]int{},
		roles:    map[string]graph.NodeID{},
		hosts:    map[string]graph.NodeID{},
		patterns: map[string]graph.NodeID{},
		edges:    map[string]int{},
		servers:  map[int]server{},
		busy:     map[int]bool{},
		loops:    map[int]graph.NodeID{},
	}
	b.machine = b.g.Add(graph.Node{ID: "machine", Type: graph.Machine, Label: "This laptop"})
	b.aws()
	b.github()
	b.ssh()

	rep := Report{Graph: b.g, Analysis: graph.Analyse(&b.g)}
	// A key that works always opens something, so none may count for
	// nothing. One whose every server lies behind a jump host that no key
	// file here opens gets an unknown of its own.
	blocked := false
	for _, c := range rep.Analysis.Cuts {
		if c.Opens == 0 {
			b.unknown(c.Credential, "whatever this key opens some other way", unknownBlocked)
			blocked = true
		}
	}
	if blocked {
		rep.Graph, rep.Analysis = b.g, graph.Analyse(&b.g)
	}
	b.lists(&rep)
	return rep
}

type builder struct {
	g       graph.Graph
	res     finders.Results
	machine graph.NodeID
	count   map[string]int
	// roles, hosts and patterns hold the nodes that several credentials
	// may lead to, so that each is one node.
	roles    map[string]graph.NodeID
	hosts    map[string]graph.NodeID
	patterns map[string]graph.NodeID
	// edges holds the index of each edge by its ends, so that the same
	// step is not added twice.
	edges map[string]int
	// servers holds what was worked out for each host of the SSH result.
	// busy marks the hosts being worked out, to stop at a loop of jumps.
	servers map[int]server
	busy    map[int]bool
	// loops holds the node of each host that turned out to jump through
	// itself, made before the host was finished.
	loops map[int]graph.NodeID
}

// id returns a new node ID. IDs hold no names: a name can be long, and an
// account number is never shown whole.
func (b *builder) id(kind string) graph.NodeID {
	b.count[kind]++
	return graph.NodeID(fmt.Sprintf("%s-%d", kind, b.count[kind]))
}

// link adds an edge, unless the same step is there already. If it is there
// with less confidence, the stronger one takes its place.
func (b *builder) link(e graph.Edge) {
	key := fmt.Sprintf("%s\x00%s\x00%d\x00%v", e.From, e.To, e.Kind, e.Needs)
	if i, ok := b.edges[key]; ok {
		if e.Confidence > b.g.Edges[i].Confidence {
			b.g.Edges[i] = e
		}
		return
	}
	b.edges[key] = len(b.g.Edges)
	b.g.Link(e)
}

// unknown adds the node for whatever lies behind a door, and the edge to it.
func (b *builder) unknown(from graph.NodeID, label, says string) {
	id := b.g.Add(graph.Node{ID: b.id("unknown"), Type: graph.Unknown, Label: label})
	b.link(graph.Edge{From: from, To: id, Kind: graph.CanOpen, Confidence: graph.Guessed, Label: says})
}

func (b *builder) path(path string) string { return clean.Path(b.res.Home, path) }

func (b *builder) at(path string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s line %d", b.path(path), line)
	}
	return b.path(path)
}

func (b *builder) source(path string, line int) graph.Source {
	return graph.Source{Path: b.path(path), Line: line}
}

func quote(name string) string { return `"` + clean.Text(name) + `"` }

// account shortens an account number, as in "1234…9012".
func account(a string) string {
	if len(a) != 12 {
		return clean.Text(a)
	}
	return clean.Text(a[:4] + "…" + a[8:])
}

const dateForm = "2 January 2006"

func stamp(t time.Time) string { return t.UTC().Format(dateForm + " 15:04 UTC") }

// Plural returns "1 thing" or "3 things". A third argument gives an
// irregular plural.
func Plural(n int, noun string, irregular ...string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	if len(irregular) > 0 {
		return fmt.Sprintf("%d %s", n, irregular[0])
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// lists fills in everything in a report that is not the graph.
func (b *builder) lists(rep *Report) {
	res := b.res

	for _, h := range res.SSH.Hosts {
		for _, use := range h.Keys {
			if use.State == sshscan.HeldElsewhere {
				rep.HeldElsewhere = append(rep.HeldElsewhere, fmt.Sprintf("%s uses %s, a public key. The private half is not in a file here: a password manager or ssh-agent may hold it.", hostName(h), b.path(use.File)))
			}
		}
	}
	for _, loc := range res.SSH.Keys.Hardware {
		rep.Hardware = append(rep.Hardware, fmt.Sprintf("%s: useless without the physical key. Not counted.", b.path(loc.Path)))
	}

	for _, c := range res.AWS.Credentials {
		if !c.Usable {
			rep.NotUsable = append(rep.NotUsable, fmt.Sprintf("%s: %s", awsTitle(c), clean.Text(c.Why)))
		}
	}
	for _, s := range res.AWS.SSO {
		if s.Usable {
			continue
		}
		when := "expired"
		if !s.Expires.IsZero() {
			when = "expired " + s.Expires.UTC().Format(dateForm)
		}
		rep.NotUsable = append(rep.NotUsable, fmt.Sprintf("%s: %s, and nothing stored here can renew it", ssoTitle(s), when))
	}

	for _, k := range res.GitHub.Keychain {
		who := ""
		if k.Host != "" {
			who += " for " + clean.Text(k.Host)
		}
		if k.User != "" {
			who += ", user " + clean.Text(k.User)
		}
		rep.CouldntCheck = append(rep.CouldntCheck, fmt.Sprintf("GitHub CLI login%s: token held in the keychain, not checked", who))
	}
	for _, proc := range res.AWS.Processes {
		rep.CouldntCheck = append(rep.CouldntCheck, fmt.Sprintf("%s: profile %s gets its keys from another program, which is never run", b.at(proc.Path, proc.Line), quote(proc.Profile)))
	}
	for _, u := range res.SSH.Keys.Unreadable {
		rep.CouldntCheck = append(rep.CouldntCheck, fmt.Sprintf("%s: %s", b.at(u.Path, u.Line), clean.Text(u.Problem)))
	}
	for _, pr := range res.Problems {
		rep.CouldntCheck = append(rep.CouldntCheck, fmt.Sprintf("%s: %s", b.at(pr.Path, pr.Line), clean.Text(pr.Reason)))
	}
	for i, name := range res.SSH.Subfolders {
		if i == 10 {
			rep.CouldntCheck = append(rep.CouldntCheck, fmt.Sprintf("and %s inside ~/.ssh", Plural(len(res.SSH.Subfolders)-10, "more folder")))
			break
		}
		rep.CouldntCheck = append(rep.CouldntCheck, fmt.Sprintf("~/.ssh/%s: a folder. Files in it are read only if the SSH config names them", clean.Text(name)))
	}

	rep.Ignored = append(rep.Ignored, fmt.Sprintf("Ignored %s (harmless on their own).", Plural(res.SSH.Keys.PublicKeys, "public key")))
	if n := res.SSH.Keys.KnownHosts; n > 0 {
		rep.Ignored = append(rep.Ignored, fmt.Sprintf("known_hosts lists %s. It shows where this laptop connected, not which key opens what.", Plural(n, "server key")))
	}
	if n := res.AWS.Placeholders + res.GitHub.Placeholders; n > 0 {
		rep.Ignored = append(rep.Ignored, fmt.Sprintf("Ignored %s.", Plural(n, "documentation example or placeholder", "documentation examples and placeholders")))
	}
	if n := res.AWS.Incomplete; n > 0 {
		rep.Ignored = append(rep.Ignored, fmt.Sprintf("Ignored %s. A key ID alone is an identifier, not a secret.", Plural(n, "incomplete AWS key pair")))
	}
	if n := res.GitHub.OtherHosts; n > 0 {
		rep.Ignored = append(rep.Ignored, fmt.Sprintf("Ignored %s for hosts other than GitHub. They are out of scope.", Plural(n, "stored login")))
	}

	for _, p := range res.Checked {
		rep.Checked = append(rep.Checked, b.path(p))
	}
	for _, p := range res.Missing {
		rep.Missing = append(rep.Missing, b.path(p))
	}
}

// SourceText says in words where an edge comes from, as in
// `profile "deploy", ~/.aws/config line 5`. It is empty when nothing is known.
func SourceText(s graph.Source) string {
	var parts []string
	if s.Note != "" {
		parts = append(parts, s.Note)
	}
	switch {
	case s.Env != "":
		parts = append(parts, "the environment ("+s.Env+")")
	case s.Path != "" && s.Line > 0:
		parts = append(parts, fmt.Sprintf("%s line %d", s.Path, s.Line))
	case s.Path != "":
		parts = append(parts, s.Path)
	}
	return strings.Join(parts, ", ")
}
