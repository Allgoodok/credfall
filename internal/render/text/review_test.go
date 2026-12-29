package text_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Allgoodok/credfall/internal/testhome"
)

// keys writes one unlocked SSH key for each name.
func keys(t *testing.T, h *testhome.Home, names ...string) {
	t.Helper()
	for _, n := range names {
		h.Write(".ssh/"+n, testhome.Ed25519(t).OpenSSH(t))
	}
}

// The rules for what counts as one thing, each with the smallest home
// directory that shows it.
func TestPrintWhatCountsAsOneThing(t *testing.T) {
	// Two AWS keys that can become the same role: the role and its unknown
	// are counted once, so neither key protects them.
	h := testhome.New(t)
	h.Write(".aws/credentials", []byte(fmt.Sprintf("[one]\naws_access_key_id = %s\naws_secret_access_key = %s\n[two]\naws_access_key_id = %s\naws_secret_access_key = %s\n",
		testhome.AWSKeyID(t, "AKIA", "111122223333"), testhome.AWSSecret(t), testhome.AWSKeyID(t, "AKIA", "111122223333"), testhome.AWSSecret(t))))
	h.Write(".aws/config", []byte("[profile r1]\nrole_arn = arn:aws:iam::444455556666:role/Deploy\nsource_profile = one\n[profile r2]\nrole_arn = arn:aws:iam::444455556666:role/Deploy\nsource_profile = two\n"))
	out := show(t, h, nil, false)
	expect(t, out,
		"  2 credentials  →  at least 4 things they open  →  1 leads further\n",
		"Best cut from what we can see: without it, at least 1 of the 4 things above can't be reached.\n  1 other key protects as many.",
	)
	if n := strings.Count(out, "can become role Deploy in account 4444…6666"); n != 2 {
		t.Errorf("the shared role is listed %d times", n)
	}

	// Two tokens of one GitHub user: each has its own unknown, and neither
	// is said to make the other pointless.
	h = testhome.New(t)
	h.Write(".git-credentials", []byte("https://octo:"+testhome.GitHubToken(t, "ghp_")+"@github.com\n"))
	h.Write(".netrc", []byte("machine github.com login octo password "+testhome.GitHubToken(t, "ghp_")+"\n"))
	out = show(t, h, nil, false)
	expect(t, out,
		"  2 credentials  →  at least 2 things they open\n",
		"without it, at least 1 of the 2 things above can't be reached.\n  1 other key protects as many.",
	)
	if strings.Contains(out, "Removing this alone") {
		t.Errorf("a token of the same user is called pointless:\n%s", out)
	}

	// One server on two ports is two things. Port 22 is the same as none.
	h = testhome.New(t)
	keys(t, h, "k")
	h.Write(".ssh/config", []byte("Host a\n  HostName web.example.com\n  IdentityFile ~/.ssh/k\nHost b\n  HostName web.example.com\n  Port 2222\n  IdentityFile ~/.ssh/k\nHost c\n  HostName web.example.com\n  Port 22\n  IdentityFile ~/.ssh/k\n"))
	expect(t, show(t, h, nil, false),
		"  1 credential  →  2 things it opens\n",
		"     ├─ opens web.example.com (alias a) (configured: ~/.ssh/config line 3)\n     └─ opens web.example.com:2222 (alias b) (configured: ~/.ssh/config line 7)\n\n",
	)

	// A private address behind two jump hosts is two servers. The same
	// private address reached the same way is one.
	h = testhome.New(t)
	keys(t, h, "prod", "stage")
	h.Write(".ssh/config", []byte(`Host *
  IdentitiesOnly yes
Host prod-db
  HostName 10.0.0.5
  ProxyJump prod.example.com
  IdentityFile ~/.ssh/prod
Host stage-db
  HostName 10.0.0.5
  ProxyJump stage.example.com
  IdentityFile ~/.ssh/stage
Host prod.example.com
  IdentityFile ~/.ssh/prod
Host stage.example.com
  IdentityFile ~/.ssh/stage
Host one two
  HostName 10.0.0.9
  IdentityFile ~/.ssh/prod
`))
	expect(t, show(t, h, nil, false),
		"  2 credentials  →  5 things they open  →  2 lead further\n",
		"     ├─ opens prod.example.com (configured: ~/.ssh/config line 12)\n     │  └─ opens 10.0.0.5 (alias prod-db) through prod.example.com (configured: ~/.ssh/config line 6)\n     └─ opens 10.0.0.9 (alias one) (configured: ~/.ssh/config line 17)\n",
		"     └─ opens stage.example.com (configured: ~/.ssh/config line 14)\n        └─ opens 10.0.0.5 (alias stage-db) through stage.example.com (configured: ~/.ssh/config line 10)\n",
		"SSH key ~/.ssh/prod. Best cut from what we can see: without it, 3 of the 5 things above can't be reached.",
	)
}

// A list of jump hosts is a chain: each one is reached through those before
// it, and whoever holds the key to the first holds the way to all of them.
func TestPrintJumpList(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "k1", "k3", "id_ed25519")
	h.Write(".ssh/config", []byte("Host inner\n  ProxyJump h1,h2\n  IdentityFile ~/.ssh/k3\n  IdentitiesOnly yes\nHost h1\n  IdentityFile ~/.ssh/k1\n  IdentitiesOnly yes\n"))
	expect(t, show(t, h, nil, false),
		"  3 credentials  →  3 things they open  →  2 lead further\n",
		"     └─ may open h2 through h1 (guessed: the config names no key, and ssh tries this default name)\n        └─ leads on to inner, with SSH key ~/.ssh/k3 (configured: ~/.ssh/config line 3)\n",
		"     └─ opens h1 (configured: ~/.ssh/config line 6)\n        ├─ leads on to h2, with SSH key ~/.ssh/id_ed25519 (guessed: the config names no key, and ssh tries this default name)\n        └─ leads on to inner, with SSH key ~/.ssh/k3 (configured: ~/.ssh/config line 3)\n",
		"     └─ opens inner through h1, then h2 (configured: ~/.ssh/config line 3)\n",
		"SSH key ~/.ssh/k1. Best cut from what we can see: without it, 3 of the 3 things above can't be reached.\n  Better:",
	)

	// Without the key to the first one, none of the chain is counted.
	h = testhome.New(t)
	keys(t, h, "k3", "id_ed25519")
	h.Write(".ssh/config", []byte("Host inner\n  ProxyJump h1,h2\n  IdentityFile ~/.ssh/k3\n  IdentitiesOnly yes\nHost h1\n  IdentityFile none\n"))
	expect(t, show(t, h, nil, false),
		"  2 credentials  →  at least 2 things they open\n",
		"     └─ may open h2 through h1 (guessed: the config names no key, and ssh tries this default name). Not counted: no usable key file on this laptop is set to open h1\n        └─ leads on to inner, with SSH key ~/.ssh/k3 (configured: ~/.ssh/config line 3). Not counted: no usable key file on this laptop is set to open h1\n",
		"     └─ opens inner through h1, then h2 (configured: ~/.ssh/config line 3). Not counted: no usable key file on this laptop is set to open h1\n",
	)

	// A list with more hosts than are followed is cut, and said to be.
	h = testhome.New(t)
	keys(t, h, "k")
	var hops []string
	for i := 1; i <= 40; i++ {
		hops = append(hops, fmt.Sprintf("hop%d", i))
	}
	h.Write(".ssh/config", []byte("Host deep\n  ProxyJump "+strings.Join(hops, ",")+"\n  IdentityFile ~/.ssh/k\n"))
	out := show(t, h, nil, false)
	expect(t, out,
		"then hop15, then hop16 (configured: ~/.ssh/config line 3). The way to it goes through a program or a jump host that wasn't followed, so it may not be reachable directly. Not counted: no usable key file on this laptop is set to open hop1\n",
		"  ~/.ssh/config line 1: ProxyJump names more than 16 hosts; only the first 16 are followed\n",
	)
	if strings.Contains(out, "hop17") {
		t.Errorf("more than 16 jump hosts are followed:\n%s", out)
	}
}

// What the line about a server that can't be reached blames.
func TestPrintUnreachable(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "k")
	h.Write(".ssh/sk", testhome.Hardware(t).Private)
	h.Write(".ssh/config", []byte(`Host *
  IdentitiesOnly yes
Host a
  ProxyJump b
  IdentityFile ~/.ssh/k
Host b
  ProxyJump c
  IdentityFile ~/.ssh/k
Host c
  IdentityFile none
Host x
  ProxyJump y
  IdentityFile ~/.ssh/k
Host y
  ProxyJump x
  IdentityFile ~/.ssh/k
Host behind-sk
  ProxyJump hard
  IdentityFile ~/.ssh/k
Host hard
  IdentityFile ~/.ssh/sk
`))
	expect(t, show(t, h, nil, false),
		"  1 credential  →  at least 1 thing it opens\n",
		// The first host in the way that nothing opens, however far back.
		"     ├─ opens b through c (configured: ~/.ssh/config line 8). Not counted: no usable key file on this laptop is set to open c\n     │  └─ opens a through b (configured: ~/.ssh/config line 5). Not counted: no usable key file on this laptop is set to open c\n",
		// A hardware key is a file, and no use without the key itself.
		"     ├─ opens behind-sk through hard (configured: ~/.ssh/config line 19). Not counted: no usable key file on this laptop is set to open hard\n",
		// Two hosts that jump through each other: no one host is to blame.
		"     └─ opens x through y (configured: ~/.ssh/config line 13). Not counted: its jump hosts can't be reached with the key files on this laptop\n        └─ opens y through x (configured: ~/.ssh/config line 16). Not counted: its jump hosts can't be reached with the key files on this laptop\n",
	)

	// A way in that wasn't followed is said, on the line of the server.
	h = testhome.New(t)
	keys(t, h, "k")
	h.Write(".ssh/config", []byte("Host *\n  IdentitiesOnly yes\nHost cmd\n  ProxyCommand ssh -W %h:%p bastion\n  IdentityFile ~/.ssh/k\nHost tok\n  ProxyJump %r-bastion\n  IdentityFile ~/.ssh/k\n"))
	expect(t, show(t, h, nil, false),
		"     ├─ opens cmd (configured: ~/.ssh/config line 5). The way to it goes through a program or a jump host that wasn't followed, so it may not be reachable directly\n",
		"     └─ opens tok (configured: ~/.ssh/config line 8). The way to it goes through a program or a jump host that wasn't followed, so it may not be reachable directly\n",
	)
}

// The limit on lines never hides a pattern, and says what it leaves out.
func TestPrintLimit(t *testing.T) {
	h := testhome.New(t)
	keys(t, h, "k")
	var c strings.Builder
	c.WriteString("Host far1 far2\n  ProxyJump gone\n  IdentityFile ~/.ssh/k\n")
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&c, "Host n%d\n  IdentityFile ~/.ssh/k\n", i)
	}
	c.WriteString("Host *.prod.example.com\n  IdentityFile ~/.ssh/k\nHost gone\n  IdentityFile none\n")
	h.Write(".ssh/config", []byte(c.String()))
	expect(t, show(t, h, nil, false),
		"  1 credential  →  10 things it opens\n",
		"     ├─ opens any host matching *.prod.example.com (configured: ~/.ssh/config line 25)\n     ├─ opens n1 (configured: ~/.ssh/config line 5)\n",
		"     └─ opens n10 (configured: ~/.ssh/config line 23)\n     and 2 more that can't be reached, not counted\n",
	)

	// With room left, the ones that can't be reached come last.
	h = testhome.New(t)
	keys(t, h, "k")
	c.Reset()
	c.WriteString("Host far1 far2\n  ProxyJump gone\n  IdentityFile ~/.ssh/k\n")
	for i := 1; i <= 11; i++ {
		fmt.Fprintf(&c, "Host n%d\n  IdentityFile ~/.ssh/k\n", i)
	}
	c.WriteString("Host gone\n  IdentityFile none\n")
	h.Write(".ssh/config", []byte(c.String()))
	expect(t, show(t, h, nil, false),
		"  1 credential  →  11 things it opens\n",
		"     └─ opens n10 (configured: ~/.ssh/config line 23)\n     and 3 more, 2 of them not counted because they can't be reached\n",
	)
}
