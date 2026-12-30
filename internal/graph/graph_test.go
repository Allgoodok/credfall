package graph

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// build makes a graph from short lines. A node is named by its ID: the part
// before the first "-" picks its type, as in "key-a", "host-b" or "role-c".
type build struct{ g Graph }

func newGraph() *build {
	b := &build{}
	b.g.Add(Node{ID: "machine", Type: Machine, Label: "This laptop"})
	return b
}

var kinds = map[string]NodeType{"key": Credential, "id": Identity, "role": Role, "host": Host, "repo": Repo, "store": Store, "unknown": Unknown, "pattern": Pattern}

func (b *build) node(id string) NodeID {
	for _, n := range b.g.Nodes {
		if string(n.ID) == id {
			return n.ID
		}
	}
	for prefix, t := range kinds {
		if len(id) > len(prefix) && id[:len(prefix)+1] == prefix+"-" {
			b.g.Add(Node{ID: NodeID(id), Type: t, Label: id})
			if t == Credential {
				b.g.Link(Edge{From: "machine", To: NodeID(id), Kind: Holds, Confidence: Found})
			}
			return NodeID(id)
		}
	}
	panic("no type for " + id)
}

// edge links two nodes at a confidence. Any further names are jump hosts the
// edge needs.
func (b *build) edge(from, to string, c Confidence, needs ...string) *build {
	e := Edge{From: b.node(from), To: b.node(to), Kind: CanOpen, Confidence: c}
	for _, n := range needs {
		e.Needs = append(e.Needs, b.node(n))
		b.g.Link(Edge{From: b.node(n), To: e.To, Kind: LeadsThrough, Confidence: c})
	}
	b.g.Link(e)
	return b
}

func (b *build) lock(id string) *build {
	for i := range b.g.Nodes {
		if string(b.g.Nodes[i].ID) == id {
			b.g.Nodes[i].Locked = true
		}
	}
	return b
}

func best(a Analysis) string {
	if a.Best < 0 {
		return ""
	}
	return string(a.Cuts[a.Best].Credential)
}

func protects(t *testing.T, a Analysis, id string) int {
	t.Helper()
	c, ok := a.Cut(NodeID(id))
	if !ok {
		t.Fatalf("no cut for %s", id)
	}
	return c.Protects
}

// One clear winner: the key that opens the most.
func TestBestCutClearWinner(t *testing.T) {
	b := newGraph().
		edge("key-a", "host-1", Configured).
		edge("key-b", "host-2", Configured).edge("key-b", "host-3", Configured).edge("key-b", "host-4", Configured).
		edge("key-c", "host-5", Configured).edge("key-c", "host-6", Configured)
	a := Analyse(&b.g)
	if a.Credentials != 3 || a.Things != 6 || a.AtLeast || a.LeadFurther != 0 {
		t.Errorf("got %d credentials, %d things, at least %v, %d lead further", a.Credentials, a.Things, a.AtLeast, a.LeadFurther)
	}
	if best(a) != "key-b" || protects(t, a, "key-b") != 3 || protects(t, a, "key-a") != 1 || protects(t, a, "key-c") != 2 {
		t.Errorf("best cut is %q, cuts %+v", best(a), a.Cuts)
	}
}

// Ties go to higher confidence, then to an unlocked key, then by label.
func TestBestCutTies(t *testing.T) {
	// Same number, but what key-b protects is known with more confidence.
	b := newGraph().
		edge("key-a", "host-1", Guessed).edge("key-a", "host-2", Configured).
		edge("key-b", "host-3", Configured).edge("key-b", "host-4", Configured)
	if got := best(Analyse(&b.g)); got != "key-b" {
		t.Errorf("confidence: best cut is %q, want key-b", got)
	}

	// A way is as strong as its weakest edge: a guess early on makes
	// everything after it a guess.
	b = newGraph().
		edge("key-a", "id-1", Guessed).edge("id-1", "role-1", Configured).edge("id-1", "role-2", Configured).
		edge("key-b", "host-1", Configured).edge("key-b", "host-2", Guessed)
	if got := best(Analyse(&b.g)); got != "key-b" {
		t.Errorf("weakest edge: best cut is %q, want key-b", got)
	}

	// Same confidence: the unlocked key comes first.
	b = newGraph().edge("key-a", "host-1", Configured).edge("key-b", "host-2", Configured).lock("key-a")
	if got := best(Analyse(&b.g)); got != "key-b" {
		t.Errorf("locked: best cut is %q, want key-b", got)
	}

	// Nothing else differs: label order.
	b = newGraph().edge("key-b", "host-2", Configured).edge("key-a", "host-1", Configured)
	if got := best(Analyse(&b.g)); got != "key-a" {
		t.Errorf("label: best cut is %q, want key-a", got)
	}
}

// Two keys open the same door: taking one away changes nothing, and that is
// said. With nothing else on the laptop there is no best cut at all.
func TestTwoKeysOpenTheSameDoor(t *testing.T) {
	b := newGraph().edge("key-a", "host-1", Configured).edge("key-b", "host-1", Configured)
	a := Analyse(&b.g)
	if a.Things != 1 || a.Best != -1 {
		t.Errorf("got %d things and best cut %q, want 1 and none", a.Things, best(a))
	}
	for _, c := range a.Cuts {
		if c.Protects != 0 || !c.Redundant || c.Opens != 1 {
			t.Errorf("%s: %+v, want it to open 1, protect 0 and be redundant", c.Credential, c)
		}
	}

	// A third key with a door of its own is then the best cut.
	b.edge("key-c", "host-2", Guessed)
	a = Analyse(&b.g)
	if best(a) != "key-c" || protects(t, a, "key-c") != 1 {
		t.Errorf("best cut is %q, cuts %+v", best(a), a.Cuts)
	}
	if c, _ := a.Cut("key-c"); c.Redundant {
		t.Errorf("key-c is not redundant")
	}
}

// A host behind a jump host needs both: a key for the jump host and a key
// for the host. Taking away either key protects it.
func TestJumpHostNeedsBothKeys(t *testing.T) {
	b := newGraph().
		edge("key-jump", "host-bastion", Configured).
		edge("key-db", "host-db", Configured, "host-bastion")
	a := Analyse(&b.g)
	if a.Things != 2 || a.LeadFurther != 1 {
		t.Errorf("got %d things and %d that lead further, want 2 and 1", a.Things, a.LeadFurther)
	}
	if protects(t, a, "key-jump") != 2 || protects(t, a, "key-db") != 1 {
		t.Errorf("cuts %+v, want key-jump to protect 2 and key-db 1", a.Cuts)
	}
	if best(a) != "key-jump" {
		t.Errorf("best cut is %q, want key-jump", best(a))
	}

	// With no key for the jump host, the host behind it can't be reached,
	// and reaching the jump host alone opens nothing behind it.
	b = newGraph().edge("key-db", "host-db", Configured, "host-bastion").edge("key-x", "host-x", Configured)
	a = Analyse(&b.g)
	if a.Things != 1 || a.Reached["host-db"] || a.Reached["host-bastion"] {
		t.Errorf("got %d things, reached %v; want only host-x", a.Things, a.Reached)
	}
	if c, _ := a.Cut("key-db"); c.Opens != 0 || c.Protects != 0 || c.Redundant {
		t.Errorf("key-db: %+v, want it to open nothing and not be called redundant", c)
	}

	b = newGraph().edge("key-jump", "host-bastion", Configured)
	b.g.Link(Edge{From: "host-bastion", To: b.node("host-db"), Kind: LeadsThrough, Confidence: Configured})
	if a = Analyse(&b.g); a.Things != 1 || a.Reached["host-db"] {
		t.Errorf("a jump host alone opened the host behind it")
	}

	// Two hops: all three keys are needed for the last host.
	b = newGraph().
		edge("key-1", "host-1", Configured).
		edge("key-2", "host-2", Configured, "host-1").
		edge("key-3", "host-3", Configured, "host-1", "host-2")
	a = Analyse(&b.g)
	if protects(t, a, "key-1") != 3 || protects(t, a, "key-2") != 2 || protects(t, a, "key-3") != 1 {
		t.Errorf("cuts %+v, want 3, 2 and 1", a.Cuts)
	}
}

// An unknown counts as one thing, and makes every total it is part of an
// "at least". A pattern is never counted.
func TestUnknownsAndPatterns(t *testing.T) {
	b := newGraph().
		edge("key-a", "id-1", Guessed).edge("id-1", "unknown-1", Guessed).
		edge("id-1", "role-1", Configured).edge("role-1", "unknown-2", Guessed).
		edge("key-b", "unknown-3", Guessed).
		edge("key-c", "pattern-1", Configured).
		edge("key-d", "host-1", Configured)
	a := Analyse(&b.g)
	if a.Credentials != 4 || a.Things != 5 || !a.AtLeast || a.LeadFurther != 1 {
		t.Errorf("got %d credentials, %d things, at least %v, %d lead further; want 4, 5, true, 1", a.Credentials, a.Things, a.AtLeast, a.LeadFurther)
	}
	want := map[string]Cut{
		"key-a": {Opens: 3, Protects: 3, AtLeast: true},
		"key-b": {Opens: 1, Protects: 1, AtLeast: true, UnknownOnly: true},
		"key-c": {},
		"key-d": {Opens: 1, Protects: 1},
	}
	for id, w := range want {
		c, _ := a.Cut(NodeID(id))
		if c.Opens != w.Opens || c.Protects != w.Protects || c.AtLeast != w.AtLeast || c.UnknownOnly != w.UnknownOnly || c.Redundant {
			t.Errorf("%s: %+v, want %+v", id, c, w)
		}
	}
	if best(a) != "key-a" {
		t.Errorf("best cut is %q, want key-a", best(a))
	}
}

// Loops between roles end, and a role two credentials can become is
// protected by neither alone.
func TestLoopsAndSharedRoles(t *testing.T) {
	b := newGraph().
		edge("key-a", "role-1", Configured).edge("role-1", "role-2", Configured).edge("role-2", "role-1", Configured).
		edge("key-b", "role-2", Configured).edge("key-b", "host-1", Configured)
	a := Analyse(&b.g)
	if a.Things != 3 {
		t.Errorf("got %d things, want 3", a.Things)
	}
	if protects(t, a, "key-a") != 0 || protects(t, a, "key-b") != 1 || best(a) != "key-b" {
		t.Errorf("cuts %+v, best %q", a.Cuts, best(a))
	}
}

// Nothing on the laptop: nothing to count and no best cut.
func TestEmptyGraph(t *testing.T) {
	a := Analyse(&newGraph().g)
	if a.Credentials != 0 || a.Things != 0 || a.Best != -1 || len(a.Cuts) != 0 {
		t.Errorf("empty graph gave %+v", a)
	}
	if a := Analyse(&Graph{}); a.Best != -1 || a.Things != 0 {
		t.Errorf("a graph with no laptop gave %+v", a)
	}
}

// The largest graph the finders can produce is worked out quickly: 2,000
// hosts, each behind the one before and listed last first, and 2,000 tokens.
func TestLargeGraphFinishes(t *testing.T) {
	b := newGraph().edge("key-a", "host-0", Configured)
	for i := 1999; i > 0; i-- {
		b.g.Add(Node{ID: NodeID(fmt.Sprintf("host-%d", i)), Type: Host})
		b.g.Link(Edge{From: "key-a", To: NodeID(fmt.Sprintf("host-%d", i)), Kind: CanOpen, Confidence: Configured, Needs: []NodeID{NodeID(fmt.Sprintf("host-%d", i-1))}})
	}
	for i := 0; i < 2000; i++ {
		key, door := NodeID(fmt.Sprintf("key-t%d", i)), NodeID(fmt.Sprintf("unknown-%d", i))
		b.g.Add(Node{ID: key, Type: Credential})
		b.g.Add(Node{ID: door, Type: Unknown})
		b.g.Link(Edge{From: "machine", To: key, Kind: Holds, Confidence: Found})
		b.g.Link(Edge{From: key, To: door, Kind: CanOpen, Confidence: Guessed})
	}
	start := time.Now()
	a := Analyse(&b.g)
	if a.Things != 4000 || protects(t, a, "key-a") != 2000 || a.Credentials != 2001 {
		t.Errorf("got %d things and %d credentials", a.Things, a.Credentials)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %s", took)
	}
}

// The quick way of working out what a cut protects gives the same answer as
// the plain way: take the credential out, work out the whole reach again,
// and see what is gone. Checked on random graphs with jump hosts, loops and
// shared nodes.
func TestCutMatchesPlainRecount(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 400; round++ {
		var g Graph
		g.Add(Node{ID: "machine", Type: Machine})
		creds, others := 1+rng.Intn(6), 1+rng.Intn(14)
		var ids []NodeID
		for i := 0; i < creds; i++ {
			id := NodeID(fmt.Sprintf("credential-%d", i))
			g.Add(Node{ID: id, Type: Credential, Label: string(id)})
			g.Link(Edge{From: "machine", To: id, Kind: Holds, Confidence: Found})
			ids = append(ids, id)
		}
		types := []NodeType{Host, Host, Role, Identity, Unknown, Pattern}
		for i := 0; i < others; i++ {
			id := NodeID(fmt.Sprintf("node-%d", i))
			g.Add(Node{ID: id, Type: types[rng.Intn(len(types))], Label: string(id)})
			ids = append(ids, id)
		}
		for i := rng.Intn(4 * len(ids)); i > 0; i-- {
			e := Edge{From: ids[rng.Intn(len(ids))], To: ids[creds+rng.Intn(others)], Kind: CanOpen, Confidence: Confidence(rng.Intn(int(Verified) + 1))}
			for n := rng.Intn(3); n > 0; n-- {
				e.Needs = append(e.Needs, ids[creds+rng.Intn(others)])
			}
			if rng.Intn(8) == 0 {
				e.Kind = LeadsThrough
			}
			g.Link(e)
		}

		a := Analyse(&g)
		full := g.Reach("")
		for _, c := range a.Cuts {
			without := g.Reach(c.Credential)
			protects := 0
			for _, n := range g.Nodes {
				if n.Type.Destination() && full[n.ID] && !without[n.ID] {
					protects++
				}
			}
			if protects != c.Protects {
				t.Fatalf("round %d: %s protects %d by the plain way and %d by the quick way\n%+v", round, c.Credential, protects, c.Protects, g)
			}
			// What falls is the same set, of every type of node.
			falls := map[NodeID]bool{}
			for _, id := range g.Falls()[c.Credential] {
				falls[id] = true
			}
			for _, n := range g.Nodes {
				if want := full[n.ID] && !without[n.ID] && n.ID != c.Credential; want != falls[n.ID] {
					t.Fatalf("round %d: without %s, %s falls by the plain way: %v, by the quick way: %v\n%+v", round, c.Credential, n.ID, want, falls[n.ID], g)
				}
			}
		}
	}
}
