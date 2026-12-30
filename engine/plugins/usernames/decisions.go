// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"log/slog"
	"os"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
)

// reject acts on the judge's confident "unrelated" about an organization's
// lead as an automatic decision, journaled as an account proposal the
// judge rejected, so a person can approve it or take it back for review.
// It reports whether it decided; a lead a person decided, or one already
// linked, is left as it is. The judge never links a lead: what it reads is
// the profile's own word (answer).
func (u *usernames) reject(e *et.Event, s seed, h hit, acct *dbt.Entity, q *et.AccountRelevanceQuestion,
	a et.AccountRelevanceAnswer, by string) bool {
	sess := e.Session
	j := support.ReviewJournal(sess, os.LookupEnv)
	id := review.AccountProposalID(s.owner.ID, h.platform.Platform, h.handle)
	var status, reviewer string
	if j != nil {
		var err error
		if status, reviewer, err = j.AccountDecision(id); err != nil {
			return false
		}
	}
	switch {
	case reviewer != "" && !review.IsAIReviewer(reviewer):
		// a person's decision stands, and one put back for review waits
		// for them
		return false
	case status == review.ProposalApplied:
		return false
	case status == review.ProposalRejected:
		return true
	}

	sess.Log().Info("username lead judged unrelated and rejected", "platform", h.platform.Platform,
		"handle", h.handle, "confidence", a.Confidence, "reason", a.Reason, "decided_by", by,
		slog.Group("plugin", "name", u.name))
	if j == nil {
		return true
	}

	p := review.LeadProposal(subjectName(s.owner), s.owner.ID, lens.AccountEntry{
		Platform: h.platform.Platform, Type: h.kind, Handle: h.handle, URL: h.platform.Check.ProfileFor(h.handle),
		AccountID: acct.ID, Relevance: lens.RelevanceText(a.Relevance, by, a.Confidence, a.Reason),
		RelevanceAnswer: a.Relevance, RelevanceBy: by, RelevanceConfidence: a.Confidence,
		RelevanceFeatures: q.Features}, time.Now().UTC())
	_, err := j.SubmitAccounts([]review.AccountProposal{p})
	if err == nil {
		err = j.RecordAccount(review.AccountOutcome{ProposalID: id, Status: review.ProposalRejected,
			Reviewer: review.DeciderReviewer(by)})
	}
	if err != nil {
		sess.Log().Warn("username lead decision not journaled", "platform", h.platform.Platform,
			"handle", h.handle, "error", err, slog.Group("plugin", "name", u.name))
	}
	return true
}
