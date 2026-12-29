// Package finders runs every finder over one home directory.
package finders

import (
	"time"

	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/scan/aws"
	"github.com/Allgoodok/credfall/internal/scan/github"
	sshscan "github.com/Allgoodok/credfall/internal/scan/ssh"
)

// Results is everything the finders found.
type Results struct {
	Home     string
	AWS      aws.Result
	GitHub   github.Result
	SSH      sshscan.Result
	Problems []scan.Problem
	Checked  []string
	Missing  []string
	Now      time.Time
}

// Run reads the standard locations under home. It makes no connections and
// changes nothing.
func Run(home scan.Home, now time.Time) Results {
	r := scan.NewReader(home)
	res := Results{Home: home.Dir, Now: now}
	res.AWS = aws.Find(r, now)
	res.GitHub = github.Find(r)
	res.SSH = sshscan.Find(r)
	res.Problems = r.Problems()
	res.Checked = r.Checked()
	res.Missing = r.Missing()
	return res
}
