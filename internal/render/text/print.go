// Package text prints a report in the terminal, as text or as JSON.
package text

import (
	"fmt"
	"io"
	"strings"

	"github.com/Allgoodok/credfall/internal/graph"
	"github.com/Allgoodok/credfall/internal/report"
)

// Footer is printed at the end of every result.
const Footer = report.Footer

// Options change how a result is printed, and never what it says.
type Options struct {
	// Verbose adds the ignored items and the reasons.
	Verbose bool
	// Color adds terminal colour. Every coloured line says the same in
	// words, so nothing is lost without it.
	Color bool
}

// The colours, as the numbers of terminal codes. Bold marks headings, cyan
// the credentials, yellow what is guessed or unknown, faint what doesn't
// count, and red the one credential to deal with first.
const (
	plain  = ""
	bold   = "1"
	cyan   = "1;36"
	yellow = "33"
	faint  = "2"
	red    = "1;31"
)

type printer struct {
	w     io.Writer
	color bool
}

// styled prints one line. With colour on, the text of the line is wrapped in
// the colour; the blank line and the indent before it are left alone. Every
// name in a report has been cleaned, so the only terminal codes in the output
// are the ones written here.
func (p *printer) styled(style, format string, args ...any) {
	s := fmt.Sprintf(format, args...)
	text := strings.TrimLeft(s, "\n ")
	p.write(s[:len(s)-len(text)], style, text)
}

// write prints a line in two parts: what comes before the text, which is
// never coloured, and the text.
func (p *printer) write(before, style, text string) {
	if !p.color || style == plain || text == "" {
		fmt.Fprintln(p.w, before+text)
		return
	}
	fmt.Fprintf(p.w, "%s\x1b[%sm%s\x1b[0m\n", before, style, text)
}

func (p *printer) line(format string, args ...any) { p.styled(plain, format, args...) }

// head prints the first line or the name of a section.
func (p *printer) head(format string, args ...any) { p.styled(bold, format, args...) }

// section prints a list of lines under a heading, if there are any.
func (p *printer) section(name, style string, lines []string) {
	if len(lines) == 0 {
		return
	}
	p.head("\n%s", name)
	for _, l := range lines {
		p.styled(style, "  %s", l)
	}
}

// Print writes a report as text.
func Print(w io.Writer, rep report.Report, opts Options) {
	p := &printer{w: w, color: opts.Color}
	a := rep.Analysis
	nodes := rep.Graph.Index()

	if a.Credentials == 0 {
		p.head(report.NothingFound)
	} else {
		p.head("If someone got into this laptop:")
		p.head("\n  %s", summary(a))
	}

	tree := newTree(&rep.Graph, a)
	for _, group := range report.Groups {
		first := true
		for _, n := range rep.Graph.Nodes {
			if n.Type != graph.Credential || n.Group != group {
				continue
			}
			if first {
				p.head("\n%s", group)
				first = false
			}
			p.credential(n, tree, a)
		}
	}

	p.section("PRIVATE HALF HELD ELSEWHERE", plain, rep.HeldElsewhere)
	p.section("HARDWARE KEYS", faint, rep.Hardware)
	p.section("NOT USABLE", faint, rep.NotUsable)

	switch {
	case a.Best >= 0:
		best := a.Cuts[a.Best]
		n := nodes[best.Credential]
		p.styled(red, "\nCUT THIS FIRST")
		p.line("  %s. Best cut from what we can see: without it, %s.", n.Label, protected(best, a))
		switch a.Tied {
		case 0:
		case 1:
			p.line("  1 other key protects as many. It is listed first by rule: surer links, then no passphrase, then name.")
		default:
			p.line("  %d other keys protect as many. It is listed first by rule: surer links, then no passphrase, then name.", a.Tied)
		}
		if n.Advice != "" {
			p.line("  %s", n.Advice)
		}
	case a.Things > 0:
		p.head("\nNO SINGLE CUT")
		p.line("  Each thing above is opened by more than one key, so removing any one key alone protects nothing.")
	}

	var unknown []string
	for _, c := range a.Cuts {
		if c.UnknownOnly {
			unknown = append(unknown, nodes[c.Credential].Label)
		}
	}
	if len(unknown) > 0 {
		p.head("\nUNKNOWN REACH")
		verb := "keys have"
		if len(unknown) == 1 {
			verb = "key has"
		}
		names := unknown
		if len(names) > report.MaxShown {
			names = append(append([]string{}, names[:report.MaxShown]...), fmt.Sprintf("and %d more", len(unknown)-report.MaxShown))
		}
		p.styled(yellow, "  %d %s unknown reach and may matter more than this shows: %s.", len(unknown), verb, strings.Join(names, "; "))
	}

	p.section("COULDN'T CHECK", yellow, rep.CouldntCheck)

	p.line("")
	if opts.Verbose {
		for _, l := range rep.Ignored {
			p.styled(faint, "%s", l)
		}
	}
	if len(rep.Checked) > 0 {
		p.styled(faint, "Checked: %s", strings.Join(rep.Checked, ", "))
	}
	if len(rep.Missing) > 0 {
		p.styled(faint, "Not on this machine: %s", strings.Join(rep.Missing, ", "))
	}
	if rep.Shared {
		p.line(report.SharedNote)
	}
	p.line(Footer)
}

// summary is the line of totals. A total that includes an unknown is worded
// as "at least".
func summary(a graph.Analysis) string {
	s := report.Plural(a.Credentials, "credential") + "  →  "
	if a.AtLeast {
		s += "at least "
	}
	s += report.Plural(a.Things, "thing")
	if a.Credentials == 1 {
		s += " it opens"
	} else {
		s += " they open"
	}
	switch a.LeadFurther {
	case 0:
	case 1:
		s += "  →  1 leads further"
	default:
		s += fmt.Sprintf("  →  %d lead further", a.LeadFurther)
	}
	return s
}

// protected says what taking the best cut away protects.
func protected(c graph.Cut, a graph.Analysis) string {
	if a.Things == 1 {
		return "the 1 thing above can't be reached"
	}
	atLeast := ""
	if c.AtLeast {
		atLeast = "at least "
	}
	return fmt.Sprintf("%s%d of the %d things above can't be reached", atLeast, c.Protects, a.Things)
}

// credential prints one credential: its name, what is known about it, and
// the tree of what it opens.
func (p *printer) credential(n graph.Node, t *tree, a graph.Analysis) {
	p.styled(cyan, "\n  %s", n.Label)
	for _, d := range n.Details {
		style := plain
		if d.Unsure {
			style = yellow
		}
		p.styled(style, "     %s", d.Text)
	}
	items, more, moreBlocked := t.of(n.ID)
	p.items("     ", items)
	switch {
	case more > 0 && moreBlocked == more:
		p.line("     and %d more that can't be reached, not counted", more)
	case more > 0 && moreBlocked > 0:
		p.line("     and %d more, %d of them not counted because they can't be reached", more, moreBlocked)
	case more > 0:
		p.line("     and %d more", more)
	}
	if c, ok := a.Cut(n.ID); ok && c.Redundant {
		p.line("     %s", report.Redundant)
	}
}

func (p *printer) items(indent string, items []*item) {
	for i, it := range items {
		branch, below := "├─ ", "│  "
		if i == len(items)-1 {
			branch, below = "└─ ", "   "
		}
		style := plain
		if it.unsure {
			style = yellow
		}
		p.write(indent+branch, style, it.text)
		p.items(indent+below, it.kids)
	}
}
