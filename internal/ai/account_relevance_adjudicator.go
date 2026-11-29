// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"errors"
	"math"
	"strings"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/ai/classify"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// The account-relevance classifier learns, from people's decisions on the
// organization's username leads (amass review approve or reject on a lead's
// acct- proposal), whether a profile that shares one of its handles is its
// own (the positive class) or someone else's.
const (
	AccountRelevanceTask           = "account_relevance"
	AccountRelevanceFeatureVersion = "account-relevance-v1"
)

// AccountRelevanceKind is the lead question: does a profile under a handle
// taken from the footprint belong to the organization.
var AccountRelevanceKind = &AdjudicatorKind{
	Name:           "account_relevance",
	Question:       "whether a platform profile that shares one of the organization's handles is its own",
	Task:           AccountRelevanceTask,
	FeatureVersion: AccountRelevanceFeatureVersion,
	File:           "account-relevance-model.json",
	Examples:       accountRelevanceExamples,
	ModelExamples:  accountRelevanceModelExamples,
	MinExamples:    20,
	MinPrecision:   0.9,
	// the bar a lead's judgment teaches and decides at
	MinThreshold: 0.9,
	TwoSided:     true,
	Positive:     et.AccountRelevant,
	Negative:     et.AccountUnrelated,
	UsedBy:       "the engine's judging of username leads, before the main model",
}

// Kinds of anchor a lead's profile can share a word with.
const (
	AnchorName    = "name"
	AnchorAddress = "address"
	AnchorDomain  = "domain"
)

// AccountRelevanceFeatures describes a lead for the account-relevance
// classifier: the platform, whose handle it was (the organization's or a
// person's), which parts of a profile it fills in, how many links it gives
// off the platform, and which kinds of the scope's anchors (AnchorName,
// AnchorAddress, AnchorDomain) it shares a word with. Every value is in
// 0..1.
func AccountRelevanceFeatures(platform, seedKind string, parts []string, links int,
	shared []string) map[string]float64 {
	f := map[string]float64{}
	if platform != "" {
		f["platform:"+strings.ToLower(platform)] = 1
	}
	if seedKind != "" {
		f["seed:"+seedKind] = 1
	}
	for _, p := range parts {
		f["part:"+p] = 1
	}
	f["links"] = math.Min(float64(links), 5) / 5
	kinds := map[string]bool{}
	for _, s := range shared {
		kinds[s] = true
	}
	for k := range kinds {
		f["shared:"+k] = 1
	}
	f["shared_kinds"] = float64(len(kinds)) / 3
	return f
}

// accountRelevanceExamples are people's decisions on leads: approving a
// lead's proposal is positive, and rejecting it or retracting an approval
// negative. Only proposals that carry the lead's features (those the main
// model or the classifier was asked about) are examples, and no amass-ai
// decision is a label.
func accountRelevanceExamples(j *review.Journal) ([]classify.LabeledExample, []string, error) {
	entries, err := j.AccountEntries()
	if err != nil {
		return nil, nil, err
	}

	var rows []classify.LabeledExample
	for _, e := range entries {
		p, o := e.Proposal, e.Outcome
		if p.AccountID == "" || len(p.Features) == 0 || o == nil || o.Reviewer == "" ||
			strings.HasPrefix(o.Reviewer, review.InferenceSource) {
			continue
		}
		label := labelNegative
		switch e.Status {
		case review.ProposalApplied:
			label = labelPositive
		case review.ProposalRejected, review.ProposalRetracted:
		default:
			continue
		}
		rows = append(rows, classify.LabeledExample{GroupID: p.ID, Label: label, Features: p.Features})
	}
	return rows, featureNames(rows), nil
}

// accountRelevanceModelExamples are the main model's confident judgments
// (modelLabelConfidence or above) on leads no person decided: those still
// waiting for one, and those the model linked or rejected on its own. The
// classifier's own answers are never among them, and a person's decision
// replaces the model's.
func accountRelevanceModelExamples(j *review.Journal) ([]classify.LabeledExample, error) {
	entries, err := j.AccountEntries()
	if err != nil {
		return nil, err
	}

	var rows []classify.LabeledExample
	for _, e := range entries {
		p, o := e.Proposal, e.Outcome
		standing := (e.Status == review.ProposalPending && o == nil) ||
			((e.Status == review.ProposalApplied || e.Status == review.ProposalRejected) && o != nil &&
				decidedByMainModel(o.Reviewer))
		if !standing || p.AccountID == "" || len(p.Features) == 0 || !isMainModel(p.ModelBy) ||
			p.ModelConfidence < modelLabelConfidence {
			continue
		}
		var label string
		switch p.ModelRelevance {
		case et.AccountRelevant:
			label = labelPositive
		case et.AccountUnrelated:
			label = labelNegative
		default:
			continue
		}
		rows = append(rows, classify.LabeledExample{GroupID: p.ID, Label: label, Features: p.Features})
	}
	return rows, nil
}

// AccountRelevanceDecider judges username leads: a trained account-relevance
// classifier first, and the main model when the classifier is unsure, or
// when the classifier may only advise and a model is there to decide. The
// classifier's answers are advice unless Applies (options.ai
// classifier_applies) is set.
type AccountRelevanceDecider struct {
	Classifier *classify.LinearModel
	Applies    bool
	Model      *AccountRelevanceModel
}

var _ et.AccountRelevanceDecider = (*AccountRelevanceDecider)(nil)

// Name implements et.AccountRelevanceDecider.
func (d *AccountRelevanceDecider) Name() string {
	if d.Model != nil {
		return d.Model.Name()
	}
	if d.Classifier != nil {
		return "classifier " + d.Classifier.ModelID
	}
	return "nothing"
}

// Decide implements et.AccountRelevanceDecider.
func (d *AccountRelevanceDecider) Decide(ctx context.Context, q *et.AccountRelevanceQuestion) (
	et.AccountRelevanceAnswer, error) {
	if q == nil {
		return et.AccountRelevanceAnswer{}, errors.New("no lead to judge")
	}
	if d.Classifier != nil && (d.Applies || d.Model == nil) {
		if relevant, confidence, ok := twoSidedClass(d.Classifier, q.Features); ok {
			a := et.AccountRelevanceAnswer{Relevance: et.AccountUnrelated, Confidence: confidence,
				DecidedBy: "classifier " + d.Classifier.ModelID, AdviceOnly: !d.Applies,
				Reason: "learned from the leads people decided, with the same evidence"}
			if relevant {
				a.Relevance = et.AccountRelevant
			}
			return a, nil
		}
	}
	if d.Model != nil {
		return d.Model.Decide(ctx, q)
	}
	return et.AccountRelevanceAnswer{}, errors.New("the classifier is not sure and there is no main model")
}
