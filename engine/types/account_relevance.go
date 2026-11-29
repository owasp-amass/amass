// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package types

import "context"

// Answers an AccountRelevanceDecider can give.
const (
	AccountRelevant  = "relevant"
	AccountUnrelated = "unrelated"
	AccountUnclear   = "unclear"
)

// AccountRelevanceQuestion asks whether a platform profile found under a
// handle taken from the footprint (a lead: it shares the handle, and
// nothing in it ties it to the scope by rule) belongs to the subject the
// handle came from.
type AccountRelevanceQuestion struct {
	// Platform and Handle name the profile, and Profile is its page.
	Platform string
	Handle   string
	Profile  string
	// Subject is who the handle was taken for: the organization or person
	// it would belong to.
	Subject string
	// Evidence is what is known, one fact per line: how the handle was
	// taken, what the profile says of itself, and the scope's anchors (the
	// subject's names, domains and places). An answer cites the facts it
	// rests on by number, from 1.
	Evidence []string
	// Features describe the lead for a trained classifier
	// (ai.AccountRelevanceFeatures).
	Features map[string]float64
}

// AccountRelevanceAnswer is a decider's answer: relevant, unrelated or
// unclear, its confidence (0..100) that the answer is right, a one-sentence
// reason and the numbers of the evidence it rests on.
type AccountRelevanceAnswer struct {
	Relevance  string
	Confidence int
	Reason     string
	Cites      []int
	// DecidedBy names what answered (a classifier or a model) when it is
	// not the decider itself; AdviceOnly keeps a confident answer from
	// being applied, so it is kept as advice.
	DecidedBy  string
	AdviceOnly bool
}

// AccountRelevanceDecider judges username leads. The engine asks it in the
// background (support.BackgroundLane); a relevant answer at the
// attribution bar is applied under attribution auto, and any other answer
// is kept on the account as advice. It writes nothing itself.
type AccountRelevanceDecider interface {
	// Name names the decider in the log and on the account, such as a model.
	Name() string
	Decide(ctx context.Context, q *AccountRelevanceQuestion) (AccountRelevanceAnswer, error)
}
