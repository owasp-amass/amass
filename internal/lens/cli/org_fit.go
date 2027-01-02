// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// OrgFitKind names the questions about how two organizations relate, which
// several kinds of proposal ask, where a page lists them together.
const OrgFitKind = "org_fit"

// Answer is one way two organizations can relate, as a person is offered it.
type Answer struct {
	// As is what the decision carries (-as); empty for the answer that they
	// are not related, which rejects the question.
	As   string `json:"as,omitempty"`
	Says string `json:"says"`
	// Hint says when it is the answer, and Does what choosing it does.
	Hint string `json:"hint"`
	Does string `json:"does"`
	Best bool   `json:"best,omitempty"`
	// Turned is set on the answers where the other is below the subject.
	Turned bool `json:"turned,omitempty"`
}

// orgFitQuestion asks how two organizations relate, in one line.
func orgFitQuestion(q review.OrgQuestion) string {
	return fmt.Sprintf("How does %s relate to %s?", q.Subject, q.Other)
}

// askAllFit asks it of n organizations with one other, by the answer that
// was proposed for all of them.
func askAllFit(q review.OrgQuestion) func(int) string {
	return func(n int) string {
		switch q.Proposed {
		case lens.FitSubsidiary:
			return fmt.Sprintf("Are these %d organizations subsidiaries of %s?", n, q.Other)
		case lens.FitAffiliate:
			return fmt.Sprintf("Are these %d organizations affiliated with %s?", n, q.Other)
		}
		return fmt.Sprintf("Are these %d organizations part of %s?", n, q.Other)
	}
}

// pairNames are what an explanation calls the two organizations, told apart
// by their records when both have one name.
func pairNames(q review.OrgQuestion, x explained) (string, string) {
	a, b := x.asset(q.SubjectID, q.Subject), x.name(q.OtherID, q.Other)
	if strings.EqualFold(a, b) {
		return fmt.Sprintf("%s (record %s)", a, q.SubjectID), fmt.Sprintf("%s (record %s)", b, q.OtherID)
	}
	return a, b
}

// answersTo are the answers a question about two organizations takes.
func answersTo(q review.OrgQuestion, x explained) []Answer {
	a, b := pairNames(q, x)
	one := x.each == "" // not a question about several at once
	recorded := func(what, label string) string {
		return eachBegins(fmt.Sprintf("%s will be recorded as %s, with the relation %s.", a, what, label)) + canUndo
	}
	turned := func(what, label string) string {
		return fmt.Sprintf("%s will be recorded as %s, with the relation %s.", b, what, label) + canUndo
	}
	var out []Answer
	add := func(fit lens.Fit, says, hint, does string, isTurned bool) {
		out = append(out, Answer{As: string(fit), Says: says, Hint: hint, Does: does, Best: fit == q.Best, Turned: isTurned})
	}
	if one {
		add(lens.FitSame, "They are the same organization", "Two records of one. They become one, and it keeps both names.",
			"The two records will become one, with everything linked to either and both names."+canUndo, false)
	}
	add(lens.FitPart, "It is a part of "+b, "A department, a campus, an office or a building. Its assets count as "+b+"'s.",
		recorded("a part of "+b, "org_unit"), false)
	if one {
		add(lens.FitHasPart, b+" is a part of it", "A department, a campus, an office or a building. "+b+"'s assets count as its.",
			turned("a part of "+a, "org_unit"), true)
	}
	add(lens.FitSubsidiary, "It is a subsidiary of "+b, "A separate company that "+b+" controls. Its assets count as "+b+"'s.",
		recorded("a subsidiary of "+b, "subsidiary"), false)
	if one {
		add(lens.FitHasSubsidiary, b+" is a subsidiary of it", "A separate company that it controls. "+b+"'s assets count as its.",
			turned("a subsidiary of "+a, "subsidiary"), true)
	}
	add(lens.FitAffiliate, "It is affiliated with "+b, "Separate, and neither controls the other, such as a foundation. Its assets don't count as "+b+"'s.",
		recorded("affiliated with "+b, "affiliate"), false)
	return append(out, Answer{Says: "They are not related", Hint: "Nothing is recorded, and Amass won't ask again.",
		Does: nothingRecorded})
}

// explainFit adds to an explanation what a question about two organizations
// means and the answers it takes.
func explainFit(out Explanation, q review.OrgQuestion, x explained) Explanation {
	a, b := pairNames(q, x)
	out.Means = eachBegins(fmt.Sprintf("%s and %s have something in common, and only a person can say how they relate.", a, b))
	if x.each == "" {
		out.Subject, out.Other = &NamedOrg{ID: q.SubjectID, Name: a}, &NamedOrg{ID: q.OtherID, Name: b}
	} else {
		out.Means = eachBegins(fmt.Sprintf("%s has something in common with %s, and only a person can say how they relate.", a, b))
	}
	if strings.HasPrefix(q.ID, review.OrgPairPrefix) {
		out.Means = fmt.Sprintf("You choose how %s relates to %s.", a, b)
	}
	out.Asks, out.Answers = fmt.Sprintf("How does %s relate to %s?", a, b), answersTo(q, x)
	if strings.HasPrefix(q.ID, review.OrgPairPrefix) {
		// a person who asks it knows that they are related
		out.Answers = out.Answers[:len(out.Answers)-1]
	}
	for _, o := range out.Answers {
		if o.As == string(q.Proposed) {
			out.Approve = o.Does
		}
	}
	out.Reject = nothingRecorded
	return out
}

// fitEffect says what approving a question with an answer does, for the
// approval the user is shown; empty when as is no answer.
func fitEffect(as string) string {
	switch fit := lens.Fit(as); {
	case fit == lens.FitSame:
		return "Approving merges the two organizations into one record, which keeps both names. It can be retracted, " +
			"which restores the other."
	case fit.Known():
		label, _ := fit.Relation()
		return fmt.Sprintf("Approving records that the first organization is to the second: %s, with an %s relation. It "+
			"can be retracted later.", strings.ReplaceAll(as, "_", " "), label)
	}
	return ""
}

// decideOrgFit approves a question about two organizations with an answer;
// done is false when it is what the proposal proposed, which approving it
// already records.
func decideOrgFit(ctx context.Context, g oamrepo.Adapter, j *review.Journal, c Choice, out *bytes.Buffer) (done bool,
	err error) {
	id, as, reviewer := c.ID, c.As, c.Reviewer
	if as == "" && c.Under == "" && !strings.HasPrefix(id, review.OrgPairPrefix) {
		return false, nil
	}
	if reviewer == "" {
		return false, errors.New("the proposal's ID and -reviewer are required")
	}
	q, err := orgQuestion(ctx, g, j, id)
	if err != nil {
		return false, err
	}
	if c.Under != "" {
		under, err := parentNamed(ctx, g, q.OtherID, nil, c.Under)
		if err != nil {
			return false, err
		}
		as = cmp.Or(as, string(relatesAs(q)))
		if under != nil {
			switch under.ID {
			case "":
				return false, errors.New("choose a stored organization: only a unit a document names can be put under a new one")
			case q.SubjectID:
				return false, fmt.Errorf("%s cannot be related to itself", q.Subject)
			}
			// another organization than the one asked about
			q.Other, q.OtherID, q.Proposed = under.Name, under.ID, ""
		}
	}
	fit := lens.Fit(as)
	if !fit.Known() {
		return false, fmt.Errorf("say how the two organizations relate with -as: %s", fitNames())
	}
	if fit == q.Proposed {
		return false, nil
	}
	if fit == lens.FitPart && strings.HasPrefix(id, review.OrgPairPrefix) {
		if done, err := moveBelow(ctx, g, j, q.SubjectID, q.OtherID, reviewer, out); done || err != nil {
			return true, err
		}
	}
	recorded, err := review.RecordOrgFit(ctx, g, j, q, fit, reviewer)
	if err != nil {
		return true, err
	}
	_, err = fmt.Fprintf(out, "Recorded: %s [%s] is to %s [%s]: %s. Undo with `amass review retract %s`.\n", q.Subject,
		q.SubjectID, q.Other, q.OtherID, strings.ReplaceAll(as, "_", " "), recorded)
	return true, err
}

// orgQuestion finds a question about two organizations, and refuses one
// about anything else.
func orgQuestion(ctx context.Context, g graph.Graph, j *review.Journal, id string) (review.OrgQuestion, error) {
	if strings.HasPrefix(id, review.OrgPairPrefix) {
		return orgPair(ctx, g, id)
	}
	if j == nil {
		return review.OrgQuestion{}, errors.New("-journal required")
	}
	q, ok, err := j.OrgQuestion(id)
	if err == nil && !ok {
		err = fmt.Errorf("proposal %s does not ask how two organizations relate: -as does not apply", id)
	}
	return q, err
}

// orgPair is a person's own question about two stored organizations, with
// their names and the answer those suggest.
func orgPair(ctx context.Context, g graph.Graph, id string) (review.OrgQuestion, error) {
	q, err := review.OrgPair(id)
	if err != nil {
		return q, err
	}
	for _, end := range []struct {
		id   string
		name *string
	}{{q.SubjectID, &q.Subject}, {q.OtherID, &q.Other}} {
		a, err := g.GetAsset(ctx, end.id)
		if err != nil || a.Type != "Organization" {
			return q, fmt.Errorf("%s is not a stored organization", end.id)
		}
		*end.name = graph.AssetLabel(a)
	}
	q.Best = lens.BestFit(q.Subject, q.Other, nil)
	return q, nil
}

// OrgPairDetail describes and explains a person's own question about two
// stored organizations (review.OrgPairID), which no proposal in the
// journal asks; ok is false for any other ID.
func OrgPairDetail(ctx context.Context, g graph.Graph, id string, assets AssetContext) (d ProposalDetail, e Explanation,
	ok bool, err error) {
	if !strings.HasPrefix(id, review.OrgPairPrefix) {
		return d, e, false, nil
	}
	if g == nil {
		return d, e, true, errors.New("no asset database is open")
	}
	q, err := orgPair(ctx, g, id)
	if err != nil {
		return d, e, true, err
	}
	d = ProposalDetail{Kind: OrgFitKind, Status: q.Status,
		Text: fmt.Sprintf("%s  %s\n", id, orgFitQuestion(q))}
	if assets != nil {
		d.Text += assetsText([]string{q.SubjectID, q.OtherID}, assets)
	}
	e = explainFit(Explanation{describe: []string{q.SubjectID, q.OtherID}}, q, explained{name: recordedName})
	return d, e, true, nil
}

// rejectOrgQuestion records that the two organizations a merge, department
// or subsidiary question asks about are not related.
func rejectOrgQuestion(j *review.Journal, id, reviewer string, out io.Writer) (done bool, err error) {
	q, ok, err := j.OrgQuestion(id)
	if err != nil || !ok || strings.HasPrefix(id, review.OrgPairPrefix) {
		return false, err
	}
	if reviewer == "" {
		return false, errors.New("the proposal's ID and -reviewer are required")
	}
	if q.Status != review.ProposalPending {
		return false, fmt.Errorf("proposal %s is already %s", id, q.Status)
	}
	if err := j.RejectOrgQuestion(id, reviewer, review.Answered{As: review.FitUnrelated}); err != nil {
		return false, err
	}
	_, err = fmt.Fprintf(out, "Rejected %s: %s and %s are not related. Nothing was written, and Amass will not ask "+
		"about the two again.\n", id, q.Subject, q.Other)
	return true, err
}

func fitNames() string {
	names := make([]string, len(lens.Fits))
	for i, f := range lens.Fits {
		names[i] = string(f)
	}
	return strings.Join(names, ", ")
}
