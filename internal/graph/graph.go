// Package graph holds what a scan found as nodes and edges, and works out
// what can be reached from the laptop and which credential protects the most.
//
// It reads nothing. Every string in a graph is already fit to show: whatever
// builds the graph cleans the names first.
package graph

// NodeID identifies a node within one graph.
type NodeID string

// NodeType says what a node stands for.
type NodeType int

const (
	// Machine is the laptop. A graph has one.
	Machine NodeType = iota + 1
	// Credential is a key, token or saved sign-in.
	Credential
	// Identity is who a credential logs in as.
	Identity
	// Role is an AWS role.
	Role
	// Host is a server.
	Host
	// Repo is a repository.
	Repo
	// Store is a store of secrets.
	Store
	// Unknown is whatever lies behind a door that can't be seen through.
	Unknown
	// Pattern is a set of servers named by a wildcard, or "every host". It
	// is shown, and is never counted: nobody can say how many servers it is.
	Pattern
)

var nodeTypes = map[NodeType]string{
	Machine: "machine", Credential: "credential", Identity: "identity", Role: "role",
	Host: "host", Repo: "repo", Store: "store", Unknown: "unknown", Pattern: "pattern",
}

func (t NodeType) String() string { return nodeTypes[t] }

// MarshalText gives the name used in JSON.
func (t NodeType) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// Destination reports whether a node of this type counts as a thing that
// falls: a role, a host, a repository, a store, or an unknown.
func (t NodeType) Destination() bool {
	switch t {
	case Role, Host, Repo, Store, Unknown:
		return true
	}
	return false
}

// EdgeKind says what an edge means.
type EdgeKind int

const (
	// Holds runs from the laptop to a credential stored on it.
	Holds EdgeKind = iota + 1
	LogsInAs
	CanBecome
	CanOpen
	CanReadSecretsIn
	// LeadsThrough runs from a jump host to a host behind it. It is drawn,
	// and gives no reach by itself: the host behind still needs its own key.
	LeadsThrough
)

var edgeKinds = map[EdgeKind]string{
	Holds: "holds", LogsInAs: "logs_in_as", CanBecome: "can_become", CanOpen: "can_open",
	CanReadSecretsIn: "can_read_secrets_in", LeadsThrough: "leads_through",
}

func (k EdgeKind) String() string { return edgeKinds[k] }

// MarshalText gives the name used in JSON.
func (k EdgeKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// Confidence says how an edge is known. A higher value is stronger.
type Confidence int

const (
	// Guessed means it was worked out, not read.
	Guessed Confidence = iota + 1
	// Configured means a local settings file says so. It was not tested.
	Configured
	// Documented means an AWS export shows it.
	Documented
	// Verified means the provider confirmed it online.
	Verified
	// Found means the thing itself is on the laptop. Only "holds" edges
	// have it: a key file that was read is not a claim about anything else.
	Found
)

var confidences = map[Confidence]string{
	Guessed: "guessed", Configured: "configured", Documented: "documented", Verified: "verified", Found: "found",
}

func (c Confidence) String() string { return confidences[c] }

// MarshalText gives the name used in JSON.
func (c Confidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// Source says what showed an edge: a file and line, a variable in the
// environment, or a note in words.
type Source struct {
	Path string `json:"path,omitempty"`
	Line int    `json:"line,omitempty"`
	Env  string `json:"env,omitempty"`
	Note string `json:"note,omitempty"`
}

// Detail is one line of description under a credential.
type Detail struct {
	Text string `json:"text"`
	// Unsure is true when the line states a guess or something unknown.
	Unsure bool `json:"unsure,omitempty"`
}

// Node is one thing in the graph.
type Node struct {
	ID    NodeID   `json:"id"`
	Type  NodeType `json:"type"`
	Label string   `json:"label"`

	// The rest is set for credentials only.

	// Group is the heading a credential is listed under.
	Group   string   `json:"group,omitempty"`
	Details []Detail `json:"details,omitempty"`
	// Locked is true when the credential needs a passphrase.
	Locked bool `json:"locked,omitempty"`
	// Advice is the one fixed sentence shown if this is the best cut.
	Advice string `json:"advice,omitempty"`
}

// Edge runs from one node to another.
type Edge struct {
	From       NodeID     `json:"from"`
	To         NodeID     `json:"to"`
	Kind       EdgeKind   `json:"kind"`
	Confidence Confidence `json:"confidence"`
	Source     Source     `json:"source"`
	// Conditions are what else the step needs, in words, such as a
	// passphrase. They don't change what counts as reachable.
	Conditions []string `json:"conditions,omitempty"`
	// Needs are nodes that must be reachable too before this edge can be
	// used: the jump hosts on the way to a server. An edge with no needs
	// can be used as soon as its start is reached.
	Needs []NodeID `json:"needs,omitempty"`
	// Label says the step in words, such as "opens bastion.example.com".
	Label string `json:"label,omitempty"`
}

// Graph is the nodes and edges of one result, in the order they were added.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// Add adds a node and returns its ID.
func (g *Graph) Add(n Node) NodeID {
	g.Nodes = append(g.Nodes, n)
	return n.ID
}

// Link adds an edge.
func (g *Graph) Link(e Edge) { g.Edges = append(g.Edges, e) }

// Index returns the nodes by ID.
func (g *Graph) Index() map[NodeID]Node {
	out := make(map[NodeID]Node, len(g.Nodes))
	for _, n := range g.Nodes {
		out[n.ID] = n
	}
	return out
}

// usable reports whether an edge gives reach, given what is reached so far.
func usable(e Edge, reached map[NodeID]bool) bool {
	if e.Kind == LeadsThrough || !reached[e.From] {
		return false
	}
	for _, n := range e.Needs {
		if !reached[n] {
			return false
		}
	}
	return true
}

// plan is a graph with its nodes numbered, so that the work below indexes
// slices instead of looking names up. Edges that give no reach are left out.
type plan struct {
	g     *Graph
	index map[NodeID]int32
	edges []planEdge
	// next lists, for each node, the edges that may become usable once the
	// node is reached: those that start there and those that need it.
	next [][]int32
	// into lists the edges that end at each node.
	into [][]int32
}

type planEdge struct {
	from, to int32
	needs    []int32
	conf     Confidence
}

func (g *Graph) plan() *plan {
	p := &plan{g: g, index: make(map[NodeID]int32, len(g.Nodes)), next: make([][]int32, len(g.Nodes)), into: make([][]int32, len(g.Nodes))}
	for i, n := range g.Nodes {
		if _, twice := p.index[n.ID]; !twice {
			p.index[n.ID] = int32(i)
		}
	}
edges:
	for _, e := range g.Edges {
		if e.Kind == LeadsThrough {
			continue
		}
		from, ok := p.index[e.From]
		to, ok2 := p.index[e.To]
		if !ok || !ok2 {
			continue
		}
		pe := planEdge{from: from, to: to, conf: e.Confidence}
		for _, n := range e.Needs {
			need, ok := p.index[n]
			if !ok {
				// It needs something that isn't there, so it is never usable.
				continue edges
			}
			pe.needs = append(pe.needs, need)
		}
		i := int32(len(p.edges))
		p.edges = append(p.edges, pe)
		p.next[from] = append(p.next[from], i)
		for _, n := range pe.needs {
			if n != from {
				p.next[n] = append(p.next[n], i)
			}
		}
		p.into[to] = append(p.into[to], i)
	}
	return p
}

// usable reports whether an edge gives reach, given what is reached.
func (e planEdge) usable(reached []bool) bool {
	if !reached[e.from] {
		return false
	}
	for _, n := range e.needs {
		if !reached[n] {
			return false
		}
	}
	return true
}

// Reach returns every node that can be reached from the laptop when the node
// "without" is taken out of the graph. Pass "" to take nothing out.
func (g *Graph) Reach(without NodeID) map[NodeID]bool {
	p := g.plan()
	out := int32(-1)
	if i, ok := p.index[without]; ok {
		out = i
	}
	return p.named(p.reach(out))
}

// named turns a set of numbered nodes into a set of IDs.
func (p *plan) named(set []bool) map[NodeID]bool {
	out := map[NodeID]bool{}
	for i, in := range set {
		if in {
			out[p.g.Nodes[i].ID] = true
		}
	}
	return out
}

// reach returns what can be reached with one node taken out, or with none
// when without is -1.
func (p *plan) reach(without int32) []bool {
	reached := make([]bool, len(p.g.Nodes))
	var queue []int32
	for i, n := range p.g.Nodes {
		if n.Type == Machine && int32(i) != without && p.index[n.ID] == int32(i) {
			reached[i] = true
			queue = append(queue, int32(i))
		}
	}
	for at := 0; at < len(queue); at++ {
		for _, i := range p.next[queue[at]] {
			e := p.edges[i]
			if e.to == without || reached[e.to] || !e.usable(reached) {
				continue
			}
			reached[e.to] = true
			queue = append(queue, e.to)
		}
	}
	return reached
}

// beyond returns the reached nodes that lie on from a start node, the start
// node first.
func (p *plan) beyond(start int32, reached []bool) []int32 {
	on := make([]bool, len(reached))
	on[start] = true
	list := []int32{start}
	for at := 0; at < len(list); at++ {
		for _, i := range p.next[list[at]] {
			e := p.edges[i]
			if e.from != list[at] || on[e.to] || !reached[e.to] || !e.usable(reached) {
				continue
			}
			on[e.to] = true
			list = append(list, e.to)
		}
	}
	return list
}

// lost returns the reached nodes that can no longer be reached once one
// node is taken out.
//
// Taking a credential out can change only what lies on from it, by an edge
// that starts at or needs a node on the way. Everything else stays reached.
// So only that part is worked out again, which keeps a graph with thousands
// of credentials quick: most of them touch a handful of nodes.
func (p *plan) lost(out int32, full []bool) []int32 {
	affected := make([]bool, len(full))
	affected[out] = true
	list := []int32{out}
	for at := 0; at < len(list); at++ {
		for _, i := range p.next[list[at]] {
			e := p.edges[i]
			if affected[e.to] || !full[e.to] || !e.usable(full) {
				continue
			}
			affected[e.to] = true
			list = append(list, e.to)
		}
	}

	// still marks the affected nodes that are reached some other way.
	still := make([]bool, len(full))
	holds := func(n int32) bool { return full[n] && (!affected[n] || still[n]) }
	usable := func(e planEdge) bool {
		if !holds(e.from) {
			return false
		}
		for _, n := range e.needs {
			if !holds(n) {
				return false
			}
		}
		return true
	}
	var queue []int32
	for _, n := range list[1:] {
		for _, i := range p.into[n] {
			if usable(p.edges[i]) {
				still[n] = true
				queue = append(queue, n)
				break
			}
		}
	}
	for at := 0; at < len(queue); at++ {
		for _, i := range p.next[queue[at]] {
			e := p.edges[i]
			if e.to == out || !affected[e.to] || still[e.to] || !usable(e) {
				continue
			}
			still[e.to] = true
			queue = append(queue, e.to)
		}
	}
	var lost []int32
	for _, n := range list[1:] {
		if !still[n] {
			lost = append(lost, n)
		}
	}
	return lost
}

// Falls returns, for each credential that can be reached, every node that
// can no longer be reached once that credential is taken out. The credential
// itself is not in its list. The picture uses this to fade what a cut
// protects, so that it shows the same answer as the count.
func (g *Graph) Falls() map[NodeID][]NodeID {
	p := g.plan()
	full := p.reach(-1)
	out := map[NodeID][]NodeID{}
	for i, n := range g.Nodes {
		if n.Type != Credential || !full[i] || p.index[n.ID] != int32(i) {
			continue
		}
		list := []NodeID{}
		for _, at := range p.lost(int32(i), full) {
			list = append(list, g.Nodes[at].ID)
		}
		out[n.ID] = list
	}
	return out
}

// confidence returns, for each reached node, how sure the best way to it is.
// A way is only as strong as its weakest edge.
func (p *plan) confidence(reached []bool) []Confidence {
	conf := make([]Confidence, len(reached))
	var queue []int32
	for i, n := range p.g.Nodes {
		if n.Type == Machine && reached[i] {
			conf[i] = Found
			queue = append(queue, int32(i))
		}
	}
	// A node goes back on the queue each time its confidence rises, which
	// can happen only as many times as there are levels.
	for at := 0; at < len(queue); at++ {
		for _, i := range p.next[queue[at]] {
			e := p.edges[i]
			if !reached[e.to] || !e.usable(reached) {
				continue
			}
			c := min(conf[e.from], e.conf)
			for _, n := range e.needs {
				c = min(c, conf[n])
			}
			if c > conf[e.to] {
				conf[e.to] = c
				queue = append(queue, e.to)
			}
		}
	}
	return conf
}

// Cut says what one credential opens, and what taking it away protects.
type Cut struct {
	Credential NodeID `json:"credential"`
	// Opens counts the things reached through this credential.
	Opens int `json:"opens"`
	// Protects counts the things that can't be reached without it.
	Protects int `json:"protects"`
	// AtLeast is true when the protected things include an unknown.
	AtLeast bool `json:"at_least,omitempty"`
	// Redundant is true when the credential opens things and taking it
	// away alone protects none of them: another credential opens the same.
	Redundant bool `json:"redundant,omitempty"`
	// UnknownOnly is true when nothing it opens can be seen except an
	// unknown, so it may matter more than its number shows.
	UnknownOnly bool `json:"unknown_only,omitempty"`

	// strength counts the protected things by how sure the way to each is,
	// strongest first. It breaks ties.
	strength [int(Found) + 1]int
}

// Analysis is the reach and the best cut of one graph.
type Analysis struct {
	// Credentials counts the credentials on the laptop.
	Credentials int `json:"credentials"`
	// Things counts the destinations that can be reached.
	Things int `json:"things"`
	// AtLeast is true when Things includes an unknown.
	AtLeast bool `json:"at_least,omitempty"`
	// LeadFurther counts the things from which more things are reached.
	LeadFurther int `json:"lead_further"`
	// Cuts has one entry for each credential, in graph order.
	Cuts []Cut `json:"cuts"`
	// Best is the index in Cuts of the best cut, or -1 when no single
	// credential protects anything.
	Best int `json:"-"`
	// Tied counts the other credentials that protect as many things as the
	// best cut. The order among them is a rule, not a finding.
	Tied int `json:"tied,omitempty"`
	// Reached holds every node that can be reached from the laptop.
	Reached map[NodeID]bool `json:"-"`
}

// Cut returns the entry for one credential.
func (a Analysis) Cut(id NodeID) (Cut, bool) {
	for _, c := range a.Cuts {
		if c.Credential == id {
			return c, true
		}
	}
	return Cut{}, false
}

// Analyse works out the reach of a graph and its best cut.
//
// For each credential: take it out, and count the destinations that can no
// longer be reached. The credential that protects the most is the best cut.
// Ties go to the one whose protected things are known with more confidence,
// then to an unlocked one before a locked one, then by label.
func Analyse(g *Graph) Analysis {
	nodes := g.Index()
	p := g.plan()
	full := p.reach(-1)
	conf := p.confidence(full)
	a := Analysis{Best: -1, Reached: p.named(full)}

	for i, n := range g.Nodes {
		if !full[i] || !n.Type.Destination() {
			continue
		}
		a.Things++
		if n.Type == Unknown {
			a.AtLeast = true
		}
	}

	// A thing leads further when an edge runs from it to another thing that
	// is reached. A jump host leads to the hosts behind it.
	leads := map[NodeID]bool{}
	for _, e := range g.Edges {
		if e.From == e.To || !a.Reached[e.From] || !a.Reached[e.To] {
			continue
		}
		if e.Kind != LeadsThrough && !usable(e, a.Reached) {
			continue
		}
		if nodes[e.From].Type.Destination() && nodes[e.To].Type.Destination() {
			leads[e.From] = true
		}
	}
	a.LeadFurther = len(leads)

	for i, n := range g.Nodes {
		if n.Type != Credential || !full[i] {
			continue
		}
		a.Credentials++
		cut := Cut{Credential: n.ID}

		// What it opens: everything reached by going on from it.
		known := 0
		for _, at := range p.beyond(int32(i), full) {
			if t := g.Nodes[at].Type; t.Destination() {
				cut.Opens++
				if t != Unknown {
					known++
				}
			}
		}
		cut.UnknownOnly = cut.Opens > 0 && known == 0

		// What taking it away protects.
		for _, at := range p.lost(int32(i), full) {
			t := g.Nodes[at].Type
			if !t.Destination() {
				continue
			}
			cut.Protects++
			cut.strength[int(Found)-int(conf[at])]++
			if t == Unknown {
				cut.AtLeast = true
			}
		}
		cut.Redundant = cut.Opens > 0 && cut.Protects == 0
		a.Cuts = append(a.Cuts, cut)
	}

	for i, c := range a.Cuts {
		if c.Protects == 0 {
			continue
		}
		if a.Best < 0 || better(c, a.Cuts[a.Best], nodes) {
			a.Best = i
		}
	}
	for i, c := range a.Cuts {
		if a.Best >= 0 && i != a.Best && c.Protects == a.Cuts[a.Best].Protects {
			a.Tied++
		}
	}
	return a
}

// better reports whether cut a comes before cut b as the best cut.
func better(a, b Cut, nodes map[NodeID]Node) bool {
	if a.Protects != b.Protects {
		return a.Protects > b.Protects
	}
	if a.strength != b.strength {
		for i := range a.strength {
			if a.strength[i] != b.strength[i] {
				return a.strength[i] > b.strength[i]
			}
		}
	}
	na, nb := nodes[a.Credential], nodes[b.Credential]
	if na.Locked != nb.Locked {
		return !na.Locked
	}
	if na.Label != nb.Label {
		return na.Label < nb.Label
	}
	return na.ID < nb.ID
}
