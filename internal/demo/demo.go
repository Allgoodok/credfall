// Package demo holds the result for Acme Robotics, the invented company that
// "credfall demo" shows.
//
// The graph is written out by hand, so that the demo reads nothing: no file,
// no environment. A test scans the same company as an invented home directory
// and checks that the scan gives this graph.
package demo

import (
	"github.com/Allgoodok/credfall/internal/graph"
	"github.com/Allgoodok/credfall/internal/report"
)

// The values that a real scan takes from key files. They are invented, and
// they say so.
const (
	// KeyID is the access key ID of the "ci" profile, as it is shown.
	KeyID = "AKIA…ACME"
	// Unlocked and Locked are the fingerprints of the two SSH keys.
	Unlocked = "SHA256:AcmeRoboticsDemoKeyWithNoPassphrase00000000"
	Locked   = "SHA256:AcmeRoboticsDemoKeyLockedWithAPassphrase000"
)

const (
	prod    = "1111…3333"
	staging = "4444…6666"

	awsConfig = "~/.aws/config"
	sshConfig = "~/.ssh/config"
	ghHosts   = "~/.config/gh/hosts.yml"

	unknownOffline = "what it opens: unknown offline"
)

// Report returns the result for Acme Robotics.
func Report() report.Report {
	var g graph.Graph
	node := func(id graph.NodeID, t graph.NodeType, label string) {
		g.Add(graph.Node{ID: id, Type: t, Label: label})
	}
	file := func(path string, line int) graph.Source { return graph.Source{Path: path, Line: line} }
	holds := func(to graph.NodeID, src graph.Source, conditions ...string) {
		g.Link(graph.Edge{From: "machine", To: to, Kind: graph.Holds, Confidence: graph.Found, Source: src, Conditions: conditions})
	}
	unknown := func(from, to graph.NodeID, says string) {
		g.Link(graph.Edge{From: from, To: to, Kind: graph.CanOpen, Confidence: graph.Guessed, Label: says})
	}
	configured := func(from, to graph.NodeID, kind graph.EdgeKind, src graph.Source, label string, needs ...graph.NodeID) {
		g.Link(graph.Edge{From: from, To: to, Kind: kind, Confidence: graph.Configured, Source: src, Label: label, Needs: needs})
	}

	node("machine", graph.Machine, "This laptop")

	// The stored AWS key of the "ci" profile, and the three roles that
	// other profiles become from it.
	g.Add(graph.Node{
		ID: "aws-key-1", Type: graph.Credential, Group: report.GroupAWS,
		Label:   "AWS key " + KeyID + `, profile "ci"`,
		Details: []graph.Detail{{Text: "long-term key in ~/.aws/credentials line 2"}},
		Advice:  "Better: replace it with a sign-in that expires, such as IAM Identity Center (AWS SSO). Then revoke the old key by making it inactive in IAM, which can be undone if something still uses it.",
	})
	node("aws-identity-1", graph.Identity, "AWS identity in account "+prod)
	node("role-1", graph.Role, "role Deploy in account "+prod)
	node("unknown-1", graph.Unknown, "whatever role Deploy in account "+prod+" can do")
	node("role-2", graph.Role, "role StagingAdmin in account "+staging)
	node("unknown-2", graph.Unknown, "whatever role StagingAdmin in account "+staging+" can do")
	node("role-3", graph.Role, "role LogReader in account "+prod)
	node("unknown-3", graph.Unknown, "whatever role LogReader in account "+prod+" can do")
	node("unknown-4", graph.Unknown, "whatever else this key can do")

	// The token the GitHub CLI stored.
	g.Add(graph.Node{
		ID: "github-token-1", Type: graph.Credential, Group: report.GroupGitHub,
		Label:   "GitHub classic personal token for github.com, user acme-dev",
		Details: []graph.Detail{{Text: "in ~/.config/gh/hosts.yml line 3"}, {Text: "long-lived"}},
		Advice:  "Better: replace it with a fine-grained token that expires and is limited to the repositories it needs, then revoke the old token on GitHub.",
	})
	node("github-user-1", graph.Identity, "GitHub user acme-dev")
	node("unknown-5", graph.Unknown, "whatever this token can do")

	// Two SSH keys: a locked one for the build server, and one with no
	// passphrase for the bastion and the two databases behind it.
	g.Add(graph.Node{
		ID: "ssh-key-1", Type: graph.Credential, Group: report.GroupSSH, Locked: true,
		Label:   "SSH key ~/.ssh/build_key",
		Details: []graph.Detail{{Text: "ssh-rsa, locked with a passphrase, " + Locked}},
		Advice:  "Its passphrase slows an attacker down, unless an agent on this laptop already holds the key unlocked. For more, replace it with a key held on a hardware key, then remove the old public key from every server and account that accepts it.",
	})
	g.Add(graph.Node{
		ID: "ssh-key-2", Type: graph.Credential, Group: report.GroupSSH,
		Label:   "SSH key ~/.ssh/id_ed25519",
		Details: []graph.Detail{{Text: "ssh-ed25519, no passphrase, " + Unlocked}},
		Advice:  "Better: replace it with a key that has a passphrase or is held on a hardware key, then remove the old public key from every server and account that accepts it.",
	})
	node("host-1", graph.Host, "bastion.example.com (alias bastion) as ops")
	node("host-2", graph.Host, "db-1.example.com (alias db-1) as ops")
	node("host-3", graph.Host, "db-2.example.com (alias db-2) as ops")
	node("host-4", graph.Host, "build.example.com (alias build) as ci")

	holds("aws-key-1", file("~/.aws/credentials", 2))
	g.Link(graph.Edge{
		From: "aws-key-1", To: "aws-identity-1", Kind: graph.LogsInAs, Confidence: graph.Guessed,
		Source: graph.Source{Note: "worked out from the key ID"}, Label: "logs in to account " + prod,
	})
	unknown("role-1", "unknown-1", unknownOffline)
	configured("aws-identity-1", "role-1", graph.CanBecome, graph.Source{Note: `profile "deploy"`, Path: awsConfig, Line: 5}, "can become role Deploy in account "+prod)
	unknown("role-2", "unknown-2", unknownOffline)
	configured("aws-identity-1", "role-2", graph.CanBecome, graph.Source{Note: `profile "staging"`, Path: awsConfig, Line: 9}, "can become role StagingAdmin in account "+staging)
	unknown("role-3", "unknown-3", unknownOffline)
	configured("aws-identity-1", "role-3", graph.CanBecome, graph.Source{Note: `profile "logs"`, Path: awsConfig, Line: 13}, "can become role LogReader in account "+prod)
	unknown("aws-identity-1", "unknown-4", "what else it opens: unknown offline")

	holds("github-token-1", file(ghHosts, 3))
	configured("github-token-1", "github-user-1", graph.LogsInAs, file(ghHosts, 3), "logs in as GitHub user acme-dev")
	unknown("github-user-1", "unknown-5", unknownOffline)

	holds("ssh-key-1", file("~/.ssh/build_key", 0), "needs its passphrase")
	holds("ssh-key-2", file("~/.ssh/id_ed25519", 0))
	configured("ssh-key-2", "host-1", graph.CanOpen, file(sshConfig, 4), "opens bastion.example.com (alias bastion) as ops")
	configured("host-1", "host-2", graph.LeadsThrough, file(sshConfig, 6), "")
	configured("ssh-key-2", "host-2", graph.CanOpen, file(sshConfig, 10), "opens db-1.example.com (alias db-1) as ops through bastion.example.com", "host-1")
	configured("host-1", "host-3", graph.LeadsThrough, file(sshConfig, 6), "")
	configured("ssh-key-2", "host-3", graph.CanOpen, file(sshConfig, 10), "opens db-2.example.com (alias db-2) as ops through bastion.example.com", "host-1")
	configured("ssh-key-1", "host-4", graph.CanOpen, file(sshConfig, 15), "opens build.example.com (alias build) as ci")

	return report.Report{
		Graph:    g,
		Analysis: graph.Analyse(&g),
		Ignored: []string{
			"Ignored 6 public keys (harmless on their own).",
			"known_hosts lists 2 server keys. It shows where this laptop connected, not which key opens what.",
		},
		Checked: []string{awsConfig, "~/.aws/credentials", ghHosts, "~/.ssh"},
		Missing: []string{"~/.aws/cli/cache", "~/.aws/login/cache", "~/.aws/sso/cache", "~/.git-credentials", "~/.config/git/credentials", "~/.netrc"},
	}
}
