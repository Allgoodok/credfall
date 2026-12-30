package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/Allgoodok/credfall/internal/clean"
	"github.com/Allgoodok/credfall/internal/graph"
	"github.com/Allgoodok/credfall/internal/keyfile"
	"github.com/Allgoodok/credfall/internal/scan/aws"
	"github.com/Allgoodok/credfall/internal/scan/github"
	sshscan "github.com/Allgoodok/credfall/internal/scan/ssh"
	"github.com/Allgoodok/credfall/internal/secret"
)

// The advice for a best cut: fixed sentences for each situation. They say
// "replace, then revoke", because removing a key that is in use breaks
// things. None says to delete anything and none gives a command.
//
// One situation can't follow that order: a token an app got by signing in.
// GitHub ends such a token only by ending every token of that app, the new
// one too. So that advice says to revoke first, and what it will sign out.
const (
	adviceAWSStored    = "Better: replace it with a sign-in that expires, such as IAM Identity Center (AWS SSO). Then revoke the old key by making it inactive in IAM, which can be undone if something still uses it."
	adviceAWSEnv       = "Better: find what puts this key in the environment and give that a sign-in that expires, such as IAM Identity Center (AWS SSO). Then revoke the old key by making it inactive in IAM, which can be undone if something still uses it."
	adviceAWSTemporary = "It is a temporary key and ends by itself. To end it sooner, revoke in AWS the active sessions of the role or user it belongs to."
	adviceAWSLogin     = "Better: sign out of AWS on this laptop when the work is done, so the saved sign-in can't be renewed."
	adviceAWSOther     = "Better: find which service this key belongs to, replace it there, then revoke the old key."
	adviceSSO          = "Better: sign out of IAM Identity Center (AWS SSO) when the work is done, and keep its sessions short, so a saved sign-in is worth less."
	adviceTokenOwn     = "Better: replace it with a fine-grained token that expires and is limited to the repositories it needs, then revoke the old token on GitHub."
	adviceTokenFine    = "It is already the narrower kind of token. Check on GitHub that it expires and covers only the repositories it needs. To end it, replace it, then revoke the old token on GitHub."
	adviceTokenApp     = "Better: on GitHub, revoke the access of the app that made it. That ends the app's tokens on every device, so sign in again afterwards, with a tool that keeps its token in the system keychain."
	adviceTokenShort   = "This kind normally ends by itself within hours. To end it sooner, revoke on GitHub the access of the app it belongs to."
	advicePassword     = "Better: replace the stored password with a fine-grained token that expires and is limited to the repositories it needs, then change the password on GitHub."
	adviceSSHOpen      = "Better: replace it with a key that has a passphrase or is held on a hardware key, then remove the old public key from every server and account that accepts it."
	adviceSSHLocked    = "Its passphrase slows an attacker down, unless an agent on this laptop already holds the key unlocked. For more, replace it with a key held on a hardware key, then remove the old public key from every server and account that accepts it."
)

const (
	unknownOpens     = "what it opens: unknown offline"
	unknownElse      = "what else it opens: unknown offline"
	unknownSSO       = "the sign-in may allow more than the config lists"
	unknownGitHubSSH = "what it reaches there: unknown offline"
	unknownPattern   = "which servers that covers: unknown offline"
	unknownNoConfig  = "what it opens: unknown. No config line that was read names it"
	unknownBlocked   = "what it opens some other way: unknown. Nothing listed for it can be reached with the key files on this laptop"
	conditionMFA     = "MFA is set locally; the role may not enforce it"
	conditionLocked  = "needs its passphrase"
	conditionRenew   = "expired, and must be renewed first"
	conditionWay     = "The way to it goes through a program or a jump host that wasn't followed, so it may not be reachable directly"
	guessedDefault   = "the config names no key, and ssh tries this default name"
	guessedFromKeyID = "worked out from the key ID"
)

// ---- AWS ----

func roleText(name, acct string) string {
	return fmt.Sprintf("role %s in account %s", clean.Text(name), account(acct))
}

func awsTitle(c aws.Credential) string {
	title := "AWS key"
	if c.KeyID != "" {
		title += " " + clean.Text(c.KeyID)
	}
	if len(c.Profiles) > 0 {
		names := make([]string, len(c.Profiles))
		for i, n := range c.Profiles {
			names[i] = quote(n)
		}
		word := "profile"
		if len(names) > 1 {
			word = "profiles"
		}
		title += ", " + word + " " + strings.Join(names, ", ")
	}
	return title
}

func ssoTitle(s aws.SSOSession) string {
	title := "AWS SSO sign-in"
	if s.Name != "" {
		title += " " + quote(s.Name)
	}
	if s.Host != "" {
		title += " (" + clean.Text(s.Host) + ")"
	}
	return title
}

func (b *builder) awsLocation(l aws.Location) string {
	if l.Env != "" {
		return "the environment (" + clean.Text(l.Env) + ")"
	}
	return b.at(l.Path, l.Line)
}

func (b *builder) awsSource(l aws.Location) graph.Source {
	if l.Env != "" {
		return graph.Source{Env: clean.Text(l.Env)}
	}
	return b.source(l.Path, l.Line)
}

// role returns the node for a role, adding it the first time. Every role
// leads to an unknown of its own: what it may do can't be seen offline.
func (b *builder) role(acct, name string) graph.NodeID {
	key := acct + "/" + name
	if id, ok := b.roles[key]; ok {
		return id
	}
	id := b.g.Add(graph.Node{ID: b.id("role"), Type: graph.Role, Label: roleText(name, acct)})
	b.roles[key] = id
	b.unknown(id, "whatever "+roleText(name, acct)+" can do", unknownOpens)
	return id
}

// becomes adds the roles a credential can become. base is where the first
// step starts: the identity the credential logs in as.
func (b *builder) becomes(base graph.NodeID, roles []aws.Role) {
	for _, r := range roles {
		from := base
		// Via is "account/name". Role names hold no "/".
		if acct, name, ok := strings.Cut(r.Via, "/"); ok {
			from = b.role(acct, name)
		}
		e := graph.Edge{
			From: from, To: b.role(r.Account, r.Name), Kind: graph.CanBecome, Confidence: graph.Configured,
			Source: graph.Source{Note: "profile " + quote(r.Profile), Path: b.path(r.Path), Line: r.Line},
			Label:  "can become " + roleText(r.Name, r.Account),
		}
		if r.MFA {
			e.Conditions = []string{conditionMFA}
		}
		b.link(e)
	}
}

func (b *builder) aws() {
	for _, c := range b.res.AWS.Credentials {
		if c.Usable {
			b.awsCredential(c)
		}
	}
	for _, s := range b.res.AWS.SSO {
		if s.Usable {
			b.ssoSession(s)
		}
	}
}

func (b *builder) awsCredential(c aws.Credential) {
	n := graph.Node{ID: b.id("aws-key"), Type: graph.Credential, Label: awsTitle(c), Group: GroupAWS}
	add := func(unsure bool, format string, args ...any) {
		n.Details = append(n.Details, graph.Detail{Text: fmt.Sprintf(format, args...), Unsure: unsure})
	}

	var kind string
	switch c.Origin {
	case aws.RoleCache:
		kind, n.Advice = "temporary key saved by the AWS CLI", adviceAWSTemporary
	case aws.LoginCache:
		kind, n.Advice = `temporary key saved by "aws login"`, adviceAWSLogin
	default:
		switch c.Kind {
		case aws.LongTerm:
			kind, n.Advice = "long-term key", adviceAWSStored
			if c.Origin == aws.Environment {
				n.Advice = adviceAWSEnv
			}
		case aws.Temporary:
			kind, n.Advice = "temporary key", adviceAWSTemporary
		default:
			kind, n.Advice = "key", adviceAWSOther
		}
	}
	add(false, "%s in %s", kind, b.awsLocation(c.Locations[0]))
	if c.Kind == aws.Other {
		add(true, "its ID isn't in the format AWS uses, so it may belong to another service")
	}
	for _, l := range c.Locations[1:] {
		add(false, "same key also in %s", b.awsLocation(l))
	}
	holds := graph.Edge{From: b.machine, Kind: graph.Holds, Confidence: graph.Found, Source: b.awsSource(c.Locations[0])}
	switch {
	case c.Expired:
		// Counted only because it can be renewed.
		add(false, "expired %s, but the refresh token stored beside it may still renew it without the user", stamp(c.Expires))
		holds.Conditions = []string{conditionRenew}
	case !c.Expires.IsZero():
		add(false, "expires %s", stamp(c.Expires))
		if c.Renewable {
			add(false, "the refresh token stored beside it may renew it without the user")
		}
	case c.Kind == aws.Temporary:
		add(true, "its expiry isn't stored, so it may already have expired")
	}

	id := b.g.Add(n)
	holds.To = id
	b.link(holds)

	// base is who the key logs in as: the role it is a session of, an
	// identity in its account, or, when no account is known, nothing more
	// than the key.
	base := id
	switch {
	case c.Role != nil:
		base = b.role(c.Role.Account, c.Role.Name)
		b.link(graph.Edge{
			From: id, To: base, Kind: graph.LogsInAs, Confidence: graph.Configured,
			Source: b.awsSource(c.Locations[0]), Label: "is a session of " + roleText(c.Role.Name, c.Role.Account),
		})
	case c.Account != "":
		base = b.g.Add(graph.Node{ID: b.id("aws-identity"), Type: graph.Identity, Label: "AWS identity in account " + account(c.Account)})
		e := graph.Edge{From: id, To: base, Kind: graph.LogsInAs, Label: "logs in to account " + account(c.Account)}
		if c.AccountGuessed {
			e.Confidence, e.Source = graph.Guessed, graph.Source{Note: guessedFromKeyID}
		} else {
			e.Confidence, e.Source = graph.Configured, b.awsSource(c.Locations[0])
		}
		b.link(e)
	}
	b.becomes(base, c.Roles)
	if c.Role == nil {
		says := unknownOpens
		if len(c.Roles) > 0 {
			says = unknownElse
		}
		b.unknown(base, "whatever else this key can do", says)
	}
}

func (b *builder) ssoSession(s aws.SSOSession) {
	n := graph.Node{ID: b.id("aws-sso"), Type: graph.Credential, Label: ssoTitle(s), Group: GroupAWS, Advice: adviceSSO}
	holds := graph.Edge{From: b.machine, Kind: graph.Holds, Confidence: graph.Found, Source: b.source(s.Path, s.Line)}
	add := func(format string, args ...any) {
		n.Details = append(n.Details, graph.Detail{Text: fmt.Sprintf(format, args...)})
	}
	switch {
	case s.Expires.IsZero():
		add("saved in %s. Its expiry isn't stored", b.path(s.Path))
	case s.Expired:
		// Counted only because it can be renewed.
		add("saved in %s. Its access token expired %s, but the refresh token stored beside it may still renew it without the user", b.path(s.Path), stamp(s.Expires))
		holds.Conditions = []string{conditionRenew}
	default:
		add("saved in %s, valid until %s", b.path(s.Path), stamp(s.Expires))
		if s.Renewable {
			add("the refresh token stored beside it may renew it without the user")
		}
	}
	id := b.g.Add(n)
	holds.To = id
	b.link(holds)

	for _, r := range s.Roles {
		b.link(graph.Edge{
			From: id, To: b.role(r.Account, r.Name), Kind: graph.CanBecome, Confidence: graph.Configured,
			Source: graph.Source{Note: "profile " + quote(r.Profile), Path: b.path(r.Path), Line: r.Line},
			Label:  "opens at least " + roleText(r.Name, r.Account),
		})
	}
	b.becomes(id, s.Chain)
	b.unknown(id, "whatever else this sign-in allows", unknownSSO)
}

// ---- GitHub ----

var tokenKinds = map[github.Kind][3]string{
	github.Classic:         {"GitHub classic personal token", "long-lived", adviceTokenOwn},
	github.FineGrained:     {"GitHub fine-grained personal token", "lasts up to a year, or has no expiry", adviceTokenFine},
	github.OAuth:           {"GitHub OAuth token", "the kind GitHub CLI stores; long-lived", adviceTokenApp},
	github.AppUser:         {"GitHub App user token", "this kind normally lasts 8 hours", adviceTokenShort},
	github.AppInstallation: {"GitHub App installation token", "this kind lasts 1 hour", adviceTokenShort},
	github.Refresh:         {"GitHub refresh token", "this kind lasts 6 months", adviceTokenApp},
	github.OldStyle:        {"GitHub old-style token", "its lifetime can't be told from the token", adviceTokenOwn},
	github.Unknown:         {"GitHub token of an unrecognised kind", "its lifetime can't be told from the token", adviceTokenOwn},
	github.Password:        {"GitHub stored password", "not shaped like a token", advicePassword},
}

func (b *builder) githubLocation(l github.Location) string {
	if l.Env != "" {
		return "the environment (" + clean.Text(l.Env) + ")"
	}
	return b.at(l.Path, l.Line)
}

func (b *builder) github() {
	for _, t := range b.res.GitHub.Tokens {
		kind := tokenKinds[t.Kind]
		title := kind[0]
		if t.Host != "" {
			title += " for " + clean.Text(t.Host)
		}
		if t.User != "" {
			title += ", user " + clean.Text(t.User)
		}
		n := graph.Node{ID: b.id("github-token"), Type: graph.Credential, Label: title, Group: GroupGitHub, Advice: kind[2]}
		n.Details = append(n.Details, graph.Detail{Text: "in " + b.githubLocation(t.Locations[0])})
		for _, l := range t.Locations[1:] {
			n.Details = append(n.Details, graph.Detail{Text: "same token also in " + b.githubLocation(l)})
		}
		life := kind[1]
		if host := strings.ToLower(t.Host); t.Kind == github.Password && (host == "" || host == "github.com" || strings.HasSuffix(host, ".github.com")) {
			life += ". GitHub stopped accepting passwords for git in 2021"
		}
		n.Details = append(n.Details, graph.Detail{Text: life})

		src := graph.Source{Env: clean.Text(t.Locations[0].Env)}
		if src.Env == "" {
			src = b.source(t.Locations[0].Path, t.Locations[0].Line)
		}
		id := b.g.Add(n)
		b.link(graph.Edge{From: b.machine, To: id, Kind: graph.Holds, Confidence: graph.Found, Source: src})

		// What a token may do is the token's, not the account's: two tokens
		// of one user can differ. So each token has its own identity node
		// and its own unknown, and neither is said to make the other
		// redundant.
		door := id
		if t.User != "" {
			who := "GitHub user " + clean.Text(t.User)
			if t.Host != "" && !strings.EqualFold(t.Host, "github.com") {
				who += " on " + clean.Text(t.Host)
			}
			door = b.g.Add(graph.Node{ID: b.id("github-user"), Type: graph.Identity, Label: who})
			b.link(graph.Edge{From: id, To: door, Kind: graph.LogsInAs, Confidence: graph.Configured, Source: src, Label: "logs in as " + who})
		}
		b.unknown(door, "whatever this token can do", unknownOpens)
	}
}

// ---- SSH ----

// hostName returns how a host is shown: its real name, and its alias if that
// differs.
func hostName(h sshscan.Host) string {
	if h.Everywhere {
		return "every host ssh connects to"
	}
	if h.Pattern {
		return "any host matching " + clean.Text(h.Alias)
	}
	name := clean.Text(h.HostName)
	if h.Port != "" && h.Port != "22" {
		name += ":" + clean.Text(h.Port)
	}
	if !strings.EqualFold(h.Alias, h.HostName) {
		name += " (alias " + clean.Text(h.Alias) + ")"
	}
	return name
}

// hostLabel is hostName with the user ssh logs in as.
func hostLabel(h sshscan.Host) string {
	name := hostName(h)
	if h.User != "" && !h.Pattern {
		name += " as " + clean.Text(h.User)
	}
	return name
}

// hostNode returns the node for a server, adding it the first time. Two Host
// lines for the same server, port and user are one door, and so one node.
// A local name, such as "10.0.0.5" or "db", means a different server behind
// each jump host, so for those the jump hosts are part of what is compared.
func (b *builder) hostNode(h sshscan.Host, needs []graph.NodeID) graph.NodeID {
	name := h.HostName
	if name == "" {
		name = h.Alias
	}
	port := h.Port
	if port == "22" {
		port = ""
	}
	key := strings.ToLower(name) + "\x00" + port + "\x00" + h.User
	if h.Local {
		key += "\x00" + fmt.Sprint(needs)
	}
	if name == secret.HiddenName {
		// Hidden names all look the same. Keep the servers apart.
		key += fmt.Sprintf("\x00%s\x00%d", h.Path, h.Line)
	}
	if id, ok := b.hosts[key]; ok {
		return id
	}
	id := b.g.Add(graph.Node{ID: b.id("host"), Type: graph.Host, Label: hostLabel(h)})
	b.hosts[key] = id
	return id
}

// server is the node for one entry of the SSH result, with the jump hosts
// on the way to it.
type server struct {
	node graph.NodeID
	// needs are the nodes of the jump hosts. hops are their names as shown.
	needs []graph.NodeID
	hops  []string
}

// server returns the node for the host at index i of the SSH result, and
// what it needs. Each host is worked out once.
func (b *builder) server(i int) server {
	if s, ok := b.servers[i]; ok {
		return s
	}
	h := b.res.SSH.Hosts[i]
	if b.busy[i] {
		// Hosts that jump through each other. None of them can be reached,
		// and the loop ends here. The node is made now, and kept when the
		// host is finished.
		id, ok := b.loops[i]
		if !ok {
			id = b.g.Add(graph.Node{ID: b.id("host"), Type: graph.Host, Label: hostLabel(h)})
			b.loops[i] = id
		}
		return server{node: id}
	}
	b.busy[i] = true
	var s server
	var needs []graph.NodeID
	for n, j := range h.Jumps {
		name := clean.Text(j)
		var node graph.NodeID
		if at, ok := b.jumpIndex(h, n); ok {
			jump := b.res.SSH.Hosts[at]
			node = b.server(at).node
			// A jump is shown by its real name, when the config gives one.
			if j != secret.HiddenName && jump.HostName != "" {
				name = clean.Text(jump.HostName)
			}
		} else {
			// Nothing was read about it. It is known by its name alone.
			node = b.hostNode(sshscan.Host{Alias: j, HostName: j, Path: h.Path, Line: h.Line}, nil)
		}
		needs = append(needs, node)
		s.hops = append(s.hops, name)
	}
	delete(b.busy, i)

	if id, ok := b.loops[i]; ok {
		s.node = id
	} else {
		s.node = b.hostNode(h, needs)
	}
	for _, n := range needs {
		// Two names for the server itself are not a jump.
		if n == s.node {
			continue
		}
		s.needs = append(s.needs, n)
		b.link(graph.Edge{From: n, To: s.node, Kind: graph.LeadsThrough, Confidence: graph.Configured, Source: b.source(h.Path, h.Line)})
	}
	b.servers[i] = s
	return s
}

// jumpIndex returns the index in the SSH result of the n-th jump host of h.
// It reports false when nothing was read about that host.
func (b *builder) jumpIndex(h sshscan.Host, n int) (int, bool) {
	hosts := b.res.SSH.Hosts
	at := -1
	if n < len(h.Via) {
		// The finder says which host it is. A name can't: two hidden
		// names look the same.
		at = h.Via[n]
	} else {
		for i, other := range hosts {
			if other.Alias == h.Jumps[n] {
				at = i
				break
			}
		}
	}
	if at < 0 || at >= len(hosts) || hosts[at].Pattern {
		return 0, false
	}
	return at, true
}

func (b *builder) pattern(h sshscan.Host) graph.NodeID {
	key := h.Alias
	if h.Everywhere {
		key = "\x00everywhere"
	}
	if id, ok := b.patterns[key]; ok {
		return id
	}
	id := b.g.Add(graph.Node{ID: b.id("pattern"), Type: graph.Pattern, Label: hostName(h)})
	b.patterns[key] = id
	return id
}

func (b *builder) ssh() {
	res := b.res.SSH
	keys := res.Keys.Credentials

	// One node for each private key.
	ids := make([]graph.NodeID, len(keys))
	byFile := map[string]int{}
	for i, c := range keys {
		ids[i] = b.sshKey(c)
		for _, loc := range c.Locations {
			if _, dup := byFile[loc.Path]; !dup {
				byFile[loc.Path] = i
			}
		}
	}

	// Patterns go first, "every host" before the rest, so that a long list
	// of servers can't push them out of sight. Then the servers, in the
	// order the config has them.
	var order []int
	for i, h := range res.Hosts {
		if h.Everywhere {
			order = append(order, i)
		}
	}
	for i, h := range res.Hosts {
		if h.Pattern && !h.Everywhere {
			order = append(order, i)
		}
	}
	for i, h := range res.Hosts {
		if !h.Pattern {
			order = append(order, i)
		}
	}

	// named says which keys have a door that can be named: a server or
	// GitHub. covered says which have a pattern.
	named, covered := map[int]bool{}, map[int]bool{}
	accounts := map[int]graph.NodeID{}
	for _, at := range order {
		h := res.Hosts[at]
		for _, use := range h.Keys {
			i, ok := byFile[use.File]
			if !ok || use.State != sshscan.Here {
				continue
			}
			e := graph.Edge{From: ids[i], Kind: graph.CanOpen, Confidence: graph.Configured, Source: b.source(use.Path, use.Line)}
			verb := "opens "
			if use.Guessed {
				e.Confidence, e.Source = graph.Guessed, graph.Source{Note: guessedDefault}
				verb = "may open "
			}
			switch {
			case h.Everywhere:
				e.To, e.Label = b.pattern(h), "is offered to every host ssh connects to"
				covered[i] = true
			case h.Pattern:
				e.To, e.Label = b.pattern(h), "opens "+hostName(h)
				covered[i] = true
			case h.GitHub:
				// GitHub stands for an account there, not for a server.
				// Which account a key belongs to can't be seen, so each
				// key has its own.
				who, seen := accounts[i]
				if !seen {
					who = b.g.Add(graph.Node{ID: b.id("github-ssh"), Type: graph.Identity, Label: "a GitHub account, over SSH"})
					accounts[i] = who
					b.unknown(who, "whatever this key reaches on GitHub", unknownGitHubSSH)
				}
				e.To, e.Kind, e.Label = who, graph.LogsInAs, verb+"GitHub over SSH"
				named[i] = true
			default:
				s := b.server(at)
				e.To, e.Needs, e.Label = s.node, s.needs, verb+hostLabel(h)
				if len(s.hops) > 0 {
					e.Label += " through " + strings.Join(s.hops, ", then ")
				}
				if h.WayUnknown {
					e.Conditions = append(e.Conditions, conditionWay)
				}
				named[i] = true
			}
			b.link(e)
		}
	}

	// A key with no door that can be named still opens something.
	for i, c := range keys {
		if named[i] {
			continue
		}
		says := unknownNoConfig
		switch {
		case covered[i]:
			says = unknownPattern
		default:
			here := map[string]bool{}
			for _, loc := range c.Locations {
				here[loc.Path] = true
			}
			for _, use := range res.InSkippedMatch {
				if use.State == sshscan.Here && here[use.File] {
					says = fmt.Sprintf("what it opens: unknown. A Match block that was skipped names it (%s)", b.at(use.Path, use.Line))
					break
				}
			}
		}
		b.unknown(ids[i], "whatever this key opens", says)
	}
}

func (b *builder) sshKey(c keyfile.Credential) graph.NodeID {
	n := graph.Node{ID: b.id("ssh-key"), Type: graph.Credential, Label: "SSH key " + b.path(c.Locations[0].Path), Group: GroupSSH, Locked: c.Locked, Advice: adviceSSHOpen}
	add := func(format string, args ...any) {
		n.Details = append(n.Details, graph.Detail{Text: fmt.Sprintf(format, args...)})
	}

	keyType := "key of unknown type"
	if c.KeyType != "" {
		keyType = clean.Text(c.KeyType)
	}
	lock := "no passphrase"
	holds := graph.Edge{From: b.machine, Kind: graph.Holds, Confidence: graph.Found, Source: b.source(c.Locations[0].Path, 0)}
	if c.Locked {
		lock, n.Advice = "locked with a passphrase", adviceSSHLocked
		holds.Conditions = []string{conditionLocked}
	}
	fp := "fingerprint unknown"
	switch c.Pairing {
	case keyfile.PairExact:
		fp = clean.Text(c.Fingerprint)
	case keyfile.PairGuessed:
		fp = clean.Text(c.Fingerprint) + " (guessed)"
	}
	add("%s, %s, %s", keyType, lock, fp)
	for _, loc := range c.Locations[1:] {
		add("same key also at %s", b.path(loc.Path))
	}
	if c.Cert != nil {
		add("%s", certLine(c.Cert, b.res.Now))
	}
	for _, note := range c.Notes {
		if text := b.noteText(note); text != "" {
			add("note: %s", text)
		}
	}
	id := b.g.Add(n)
	holds.To = id
	b.link(holds)
	return id
}

// certNeverExpires is the expiry OpenSSH writes for a certificate with no end.
const certNeverExpires = ^uint64(0)

func certLine(c *keyfile.CertInfo, now time.Time) string {
	users := "any user name"
	if len(c.Principals) > 0 {
		names := make([]string, 0, len(c.Principals))
		for i, p := range c.Principals {
			if i == 10 {
				names = append(names, fmt.Sprintf("and %d more", len(c.Principals)-10))
				break
			}
			names = append(names, clean.Text(p))
		}
		users = "users " + strings.Join(names, ", ")
	}
	switch {
	case c.ValidBefore == certNeverExpires:
		return fmt.Sprintf("has a certificate for %s, with no expiry", users)
	case c.ValidBefore > 1<<40:
		return fmt.Sprintf("has a certificate for %s, valid far into the future", users)
	}
	expiry := time.Unix(int64(c.ValidBefore), 0).UTC()
	if !expiry.After(now) {
		return fmt.Sprintf("has a certificate for %s, expired %s", users, expiry.Format(dateForm))
	}
	return fmt.Sprintf("has a certificate for %s, valid until %s", users, expiry.Format(dateForm))
}

// noteText returns the one fixed sentence for a note.
func (b *builder) noteText(n keyfile.Note) string {
	switch n.Kind {
	case keyfile.NoteLoosePermissions:
		return b.path(n.Path) + " can be read by other users of this machine"
	case keyfile.NotePubMismatch:
		return b.path(n.Path) + " sits next to this key but belongs to a different one. Misleading, not dangerous"
	case keyfile.NoteGuessedPair:
		return "fingerprint taken from " + b.path(n.Path) + ". A guess, because file names can lie"
	case keyfile.NoteOpensThisMachine:
		return "this key also opens this machine: it is listed in authorized_keys"
	case keyfile.NoteUnlockedCopy:
		return "the copy at " + b.path(n.Path) + " has no passphrase, so the passphrase on the other copy protects nothing"
	}
	return ""
}
