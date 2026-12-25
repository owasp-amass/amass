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

	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// decideFunc decides one proposal as DecideNamed does, and returns what it
// reports.
type decideFunc func(decision, id, as, writtenAs string, only bool) (string, error)

// decideWith decides through g as DecideNamed does, each decision with the
// run's time limit, so a session that takes longer than it is not cut off.
func decideWith(g oamrepo.Adapter, j *review.Journal, reviewer string, timeout time.Duration) decideFunc {
	return func(decision, id, as, writtenAs string, only bool) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return DecideNamed(ctx, g, j, decision, id, as, writtenAs, reviewer, only)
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
		return strings.ToLower(strings.TrimSpace(lines.Text())), true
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
		switch answer {
		case "a", "approve":
			as, writtenAs, only, ok := approvalChoices(j, x, ask)
			if !ok {
				continue
			}
			text, err := decide(DecisionApprove, x.rec.id, as, writtenAs, only)
			if errors.Is(err, oamrepo.ErrNotAPersonName) {
				if name, ok := ask("How is the person's name written (as \"Pat Lee\")? "); ok && name != "" {
					text, err = decide(DecisionApprove, x.rec.id, as, strings.TrimSpace(lines.Text()), only)
				}
			}
			if report(out, text, err) {
				approved++
			}
		case "r", "reject":
			text, err := decide(DecisionReject, x.rec.id, "", "", false)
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
func approvalChoices(j *review.Journal, x rankedRecord, ask func(string) (string, bool)) (as, writtenAs string, only, ok bool) {
	switch {
	case review.IsNameKindProposal(x.rec.id):
		answer, ok := ask("Is the name a person's or an organization's? [p/o] ")
		switch {
		case !ok:
			return "", "", false, false
		case answer == "p" || answer == review.NameKindPerson:
			return review.NameKindPerson, "", false, true
		case answer == "o" || answer == review.NameKindOrganization:
			return review.NameKindOrganization, "", false, true
		}
		return "", "", false, false
	case x.rec.orgs != nil:
		q := x.rec.orgs
		best := cmp.Or(q.Best, q.Proposed)
		answer, ok := ask(fmt.Sprintf("%s is to %s: %s? [%s] ", q.Subject, q.Other, fitNames(), best))
		as := cmp.Or(lens.Fit(strings.ReplaceAll(answer, " ", "_")), best)
		if !ok || !as.Known() {
			return "", "", false, false
		}
		if as != lens.FitSame || len(review.InstitutionMerges(j, q.OtherID)) < 2 {
			return string(as), "", false, true
		}
		answer, ok = ask("Approve the institution's other pending merges with it? [Y/n] ")
		return string(as), "", answer == "n" || answer == "no", ok
	}
	return "", "", false, true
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
