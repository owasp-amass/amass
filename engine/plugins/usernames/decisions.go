// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"context"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
)

// decide acts on the judge's confident answer about an organization's lead
// as an automatic decision: relevant verifies the account and links it to
// the organization, unrelated rejects it, and either is journaled as an
// account proposal decided by the judge, so a person can retract or
// approve it. It reports whether it decided; a lead a person decided, or
// one the judge already linked, is left as it is.
func (u *usernames) decide(ctx context.Context, e *et.Event, s seed, h hit, acct *dbt.Entity,
	q *et.AccountRelevanceQuestion, a et.AccountRelevanceAnswer, by string) bool {
	if a.Relevance != et.AccountRelevant && a.Relevance != et.AccountUnrelated {
		return false
	}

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
	case status == review.ProposalRejected && a.Relevance == et.AccountUnrelated:
		return true
	}

	var edgeID string
	var tags []string
	if a.Relevance == et.AccountRelevant {
		for name, value := range map[string]string{"verified": "true", "verified_by": by,
			"verified_confidence": strconv.Itoa(a.Confidence)} {
			if tag := support.AddProperty(ctx, sess, acct, name, value, u.source); tag != "" {
				tags = append(tags, tag)
			}
		}
		support.AddSource(ctx, sess, acct, u.source)
		if edge := support.Link(ctx, sess, s.owner, "account", acct, u.source); edge != nil {
			edgeID = edge.ID
		}
		u.siteLinks(ctx, sess, acct, h, u.source)
		sess.Log().Info("username lead judged relevant and linked", "platform", h.platform.Platform,
			"handle", h.handle, "confidence", a.Confidence, "reason", a.Reason, "decided_by", by,
			slog.Group("plugin", "name", u.name))
	} else {
		sess.Log().Info("username lead judged unrelated and rejected", "platform", h.platform.Platform,
			"handle", h.handle, "confidence", a.Confidence, "reason", a.Reason, "decided_by", by,
			slog.Group("plugin", "name", u.name))
	}
	if j == nil {
		return true
	}

	outcome := review.ProposalRejected
	if a.Relevance == et.AccountRelevant {
		outcome = review.ProposalApplied
	}
	p := review.LeadProposal(subjectName(s.owner), s.owner.ID, lens.AccountEntry{
		Platform: h.platform.Platform, Type: h.kind, Handle: h.handle, URL: h.platform.Check.ProfileFor(h.handle),
		AccountID: acct.ID, Relevance: lens.RelevanceText(a.Relevance, by, a.Confidence, a.Reason),
		RelevanceAnswer: a.Relevance, RelevanceBy: by, RelevanceConfidence: a.Confidence,
		RelevanceFeatures: q.Features}, time.Now().UTC())
	_, err := j.SubmitAccounts([]review.AccountProposal{p})
	if err == nil {
		err = j.RecordAccount(review.AccountOutcome{ProposalID: id, Status: outcome,
			Reviewer: review.DeciderReviewer(by), EdgeID: edgeID, TagIDs: tags})
	}
	if err != nil {
		sess.Log().Warn("username lead decision not journaled", "platform", h.platform.Platform,
			"handle", h.handle, "error", err, slog.Group("plugin", "name", u.name))
	}
	return true
}
