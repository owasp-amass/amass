// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// decideFunc decides one proposal as Decide does, and returns what it
// reports.
type decideFunc func(c Choice) (string, error)

// decideWith decides through g as Decide does, each decision with the
// run's time limit, so a session that takes longer than it is not cut off.
func decideWith(g oamrepo.Adapter, j *review.Journal, reviewer string, timeout time.Duration) decideFunc {
	return func(c Choice) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		c.Reviewer = reviewer
		return Decide(ctx, g, j, c)
	}
}

// reviewNext is amass review next: it shows the most pressing proposal
// awaiting a decision in full, with what approving and declining do, asks
// whether to approve, reject or skip it, and moves to the next, ranking
// again after each decision, since a merge changes what the others are
// about. It ends when nothing is left, at q, or when in ends. A name
// proposal's approval asks whether the name is a person's or an
// organization's; a question about two organizations asks how they relate
// and, when they are the same, whether the institution's other pending
// merges go with it. exists hides proposals whose assets are gone.
func reviewNext(j *review.Journal, exists EntityExists, reviewer string, decide decideFunc, in io.Reader,
	out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}
	if reviewer == "" {
		return errors.New("-reviewer is required: it is recorded with each decision")
	}

	lines := bufio.NewScanner(in)
	ask := func(prompt string) (string, bool) {
		_, _ = fmt.Fprint(out, prompt)
		if !lines.Scan() {
			_, _ = fmt.Fprintln(out)
			return "", false
		}
		return strings.TrimSpace(lines.Text()), true
	}

	seen := map[string]bool{}
	approved, rejected, skipped := 0, 0, 0
	summary := func() error {
		_, err := fmt.Fprintf(out, "%d approved, %d rejected, %d skipped.\n", approved, rejected, skipped)
		return err
	}
	for {
		ranked, _, err := rankPending(j, exists)
		if err != nil {
			return err
		}
		var left []rankedRecord
		for _, x := range ranked {
			if !seen[x.rec.id] {
				left = append(left, x)
			}
		}
		if len(left) == 0 {
			_, _ = fmt.Fprintln(out, "Nothing more awaits a decision.")
			return summary()
		}

		x := left[0]
		if err := showNext(j, x, len(left), out); err != nil {
			return err
		}
		answer, ok := ask("Approve, reject, skip or quit? [a/r/s/q] ")
		if !ok {
			return summary()
		}
		switch strings.ToLower(answer) {
		case "a", "approve":
			c, ok := approvalChoices(j, x, ask)
			if !ok {
				continue
			}
			text, err := decide(c)
			if errors.Is(err, oamrepo.ErrNotAPersonName) {
				if name, ok := ask("How is the person's name written (as \"Pat Lee\")? "); ok && name != "" {
					c.WrittenAs = name
					text, err = decide(c)
				}
			}
			if report(out, text, err) {
				approved++
			}
		case "r", "reject":
			text, err := decide(Choice{Decision: DecisionReject, ID: x.rec.id})
			if report(out, text, err) {
				rejected++
			}
		case "s", "skip":
			skipped++
		case "q", "quit":
			return summary()
		default:
			continue
		}
		// a proposal is offered once, whatever became of it
		seen[x.rec.id] = true
	}
}

// showNext writes the proposal x in full, with its place among the n left,
// why it is placed there, and what approving and declining do.
func showNext(j *review.Journal, x rankedRecord, n int, out io.Writer) error {
	text := x.text
	if d, err := ProposalDetailText(j, x.rec.id, nil); err == nil {
		text = d.Text
	}
	approve, decline := ApprovalEffect(x.kind.name, false, "")
	_, err := fmt.Fprintf(out, "\n%d left · %s · %s\n%s\n%s\n%s\n", n, x.kind.name, x.reason(),
		strings.TrimRight(text, "\n"), approve, decline)
	return err
}

// approvalChoices asks what an approval needs beyond the proposal: what a
// name names, how two organizations relate, and whether a merge takes its
// institution's other pending merges with it. ok is false when the answer was not given.
func approvalChoices(j *review.Journal, x rankedRecord, ask func(string) (string, bool)) (c Choice, ok bool) {
	c = Choice{Decision: DecisionApprove, ID: x.rec.id}
	// a name is kept as it was typed, and any other answer is not
	choose := func(prompt string) (string, bool) {
		answer, ok := ask(prompt)
		return strings.ToLower(answer), ok
	}
	switch {
	case review.IsNameKindProposal(x.rec.id):
		answer, ok := choose("Is the name a person's or an organization's? [p/o] ")
		switch {
		case !ok:
			return c, false
		case answer == "p" || answer == review.NameKindPerson:
			c.As = review.NameKindPerson
		case answer == "o" || answer == review.NameKindOrganization:
			c.As = review.NameKindOrganization
		}
		return c, c.As != ""
	case x.rec.orgs != nil:
		q := x.rec.orgs
		best := cmp.Or(q.Best, q.Proposed)
		answer, ok := choose(fmt.Sprintf("%s is to %s: %s? Or other, for another organization. [%s] ", q.Subject, q.Other,
			fitNames(), best))
		if ok && answer == "other" {
			if c.Under, ok = ask("Which organization? Its name or ID. "); !ok || c.Under == "" {
				return c, false
			}
			best = relatesAs(*q)
			answer, ok = choose(fmt.Sprintf("%s is to %s: %s? [%s] ", q.Subject, c.Under, fitNames(), best))
		}
		as := cmp.Or(lens.Fit(strings.ReplaceAll(answer, " ", "_")), best)
		if !ok || !as.Known() {
			return c, false
		}
		c.As = string(as)
		if as != lens.FitSame || c.Under != "" || len(review.InstitutionMerges(j, q.OtherID)) < 2 {
			return c, true
		}
		answer, ok = choose("Approve the institution's other pending merges with it? [Y/n] ")
		c.Only = answer == "n" || answer == "no"
		return c, ok
	case x.rec.parent != "":
		c.Under, ok = ask(fmt.Sprintf("Part of which organization? Its name or ID, or %sNAME for a part not "+
			"recorded yet. [%s] ", NewParent, x.rec.parent))
		return c, ok
	}
	return c, true
}

// report writes what a decision reported, or why it failed, and says
// whether it was made.
func report(out io.Writer, text string, err error) bool {
	if err != nil {
		_, _ = fmt.Fprintf(out, "Not decided: %v\n", err)
		return false
	}
	_, _ = fmt.Fprint(out, text)
	if !strings.HasSuffix(text, "\n") {
		_, _ = fmt.Fprintln(out)
	}
	return true
}
