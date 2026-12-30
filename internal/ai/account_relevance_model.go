// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"fmt"
	"slices"
	"strings"

	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/ai/llm"
)

// AccountRelevanceModel lets the main model judge a username lead: a
// platform profile that shares a handle taken from the footprint, with
// nothing in it that ties it to the scope by rule. It only answers: the
// engine applies the answer at the attribution bar, or keeps it as advice,
// by the attribution mode.
type AccountRelevanceModel struct {
	Model   llm.Model
	ModelID string
	// Breaker, shared with the session's other deciders, stops asking a
	// model that keeps failing; nil never stops.
	Breaker *ModelBreaker
}

var _ et.AccountRelevanceDecider = (*AccountRelevanceModel)(nil)

// Name implements et.AccountRelevanceDecider.
func (a *AccountRelevanceModel) Name() string {
	return "model " + a.ModelID
}

const accountRelevanceInstructions = `You decide whether a public platform profile belongs to the organization or person named as the subject.
The profile was found by asking the platform for a handle taken from the subject's own domains or email addresses, so it shares the handle. Many unrelated people and organizations share a handle: sharing it is not evidence.
Judge only from the evidence given, numbered from 1: what the profile says of itself against the subject's names, domains and places. Answer "relevant" only when the profile's own words point to the subject; answer "unrelated" when they point to someone else; otherwise answer "unclear". A wrong answer is worse than none.
Reply with JSON: relevance "relevant", "unrelated" or "unclear", confidence from 0 to 1 that your answer is right, a one-sentence reason, and cites: the numbers of the evidence the reason rests on, including at least one fact from the profile.`

var accountRelevanceSchema = llm.JSONSchema{Name: "account_relevance",
	Description: "Whether the profile belongs to the subject",
	Schema: map[string]any{"type": "object", "additionalProperties": false,
		"required": []string{"relevance", "confidence", "reason", "cites"},
		"properties": map[string]any{
			"relevance": map[string]any{"type": "string",
				"enum": []string{et.AccountRelevant, et.AccountUnrelated, et.AccountUnclear}},
			"confidence": map[string]any{"type": "number", "minimum": 0, "maximum": 1},
			"reason":     map[string]any{"type": "string"},
			"cites":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
		}}}

// Decide implements et.AccountRelevanceDecider. An answer other than unclear
// must cite the evidence it rests on, or it is refused.
func (a *AccountRelevanceModel) Decide(ctx context.Context, q *et.AccountRelevanceQuestion) (et.AccountRelevanceAnswer,
	error) {
	if a == nil || a.Model == nil || q == nil || strings.TrimSpace(q.Handle) == "" {
		return et.AccountRelevanceAnswer{}, fmt.Errorf("no model or no profile to judge")
	}
	if !a.Breaker.Allow() {
		return et.AccountRelevanceAnswer{}, ErrModelStopped
	}

	history := []llm.Message{{Role: "system", Text: accountRelevanceInstructions + evidenceIsData},
		{Role: "user", Text: accountRelevanceCase(q)}}
	var reply struct {
		Relevance  string  `json:"relevance"`
		Confidence float64 `json:"confidence"`
		Reason     string  `json:"reason"`
		Cites      []int   `json:"cites"`
	}
	err := decodeJSON(ctx, a.Model, history, accountRelevanceSchema, &reply)
	a.Breaker.Record(requestErr(err))
	if err != nil {
		return et.AccountRelevanceAnswer{}, err
	}

	ans := et.AccountRelevanceAnswer{Relevance: strings.ToLower(strings.TrimSpace(reply.Relevance)),
		Confidence: int(min(max(reply.Confidence, 0), 1) * 100), Reason: strings.TrimSpace(reply.Reason)}
	if len(ans.Reason) > 400 {
		ans.Reason = ans.Reason[:400]
	}
	switch ans.Relevance {
	case et.AccountRelevant, et.AccountUnrelated:
	case et.AccountUnclear:
		return ans, nil
	default:
		return et.AccountRelevanceAnswer{}, fmt.Errorf("the model answered relevance %q", reply.Relevance)
	}

	for _, c := range reply.Cites {
		if c < 1 || c > len(q.Evidence) {
			return et.AccountRelevanceAnswer{}, fmt.Errorf("the model cited evidence %d of %d", c, len(q.Evidence))
		}
		if !slices.Contains(ans.Cites, c) {
			ans.Cites = append(ans.Cites, c)
		}
	}
	if len(ans.Cites) == 0 {
		return et.AccountRelevanceAnswer{}, fmt.Errorf("the model answered %s without citing evidence", ans.Relevance)
	}
	return ans, nil
}

// accountRelevanceCase describes the question for the model.
func accountRelevanceCase(q *et.AccountRelevanceQuestion) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Subject: %s\nProfile: the %s account %q", q.Subject, q.Platform, q.Handle)
	if q.Profile != "" {
		fmt.Fprintf(&b, " (%s)", q.Profile)
	}
	b.WriteString("\nEvidence:\n")
	if len(q.Evidence) == 0 {
		b.WriteString("(none)\n")
	}
	for i, ev := range q.Evidence {
		fmt.Fprintf(&b, "%d. %s\n", i+1, ev)
	}
	return b.String()
}
