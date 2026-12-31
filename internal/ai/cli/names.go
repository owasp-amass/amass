// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	lenscli "github.com/owasp-amass/amass/v6/internal/lens/cli"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// decideNames has the trained name-kind classifier decide the name
// proposals awaiting a decision that it is sure of, when the configuration
// lets it apply its answers (classifier_applies); otherwise it lists its
// answers as advice. Each decision is recorded as the classifier's, never as
// a training label, and can be retracted with amass review.
func decideNames(ctx context.Context, g oamrepo.Adapter, j *review.Journal, applies bool, out io.Writer) error {
	if j == nil {
		return errors.New("no review journal is configured")
	}
	status, err := ai.NameKindTrainingStatus(j)
	if err != nil {
		return err
	}
	if status.Model == "" {
		_, err := fmt.Fprintf(out, "The name-kind classifier is not trained: %d of the %d decisions it needs are "+
			"on hand. Decide name proposals with amass review (approve -as person|organization), then run amass "+
			"ai train -kind name_kind.\n", min(status.People, status.Needed), status.Needed)
		return err
	}
	answers, err := ai.NameKindPendingAnswers(j)
	if err != nil {
		return err
	}
	ids := slices.Sorted(func(yield func(string) bool) {
		for id := range answers {
			if !yield(id) {
				return
			}
		}
	})
	if len(ids) == 0 {
		_, err := fmt.Fprintf(out, "The name-kind classifier %s is sure of no pending name proposal; they wait for "+
			"you in amass review.\n", status.Model)
		return err
	}

	if !applies {
		_, _ = fmt.Fprintf(out, "The name-kind classifier %s answers %d pending name proposal(s) (advice only):\n",
			status.Model, len(ids))
		for _, id := range ids {
			a := answers[id]
			_, _ = fmt.Fprintf(out, "  %s  %s: %s (%d)\n", id, a.Name, a.Kind, a.Confidence)
		}
		_, err := fmt.Fprintln(out, "Set options.ai.classifier_applies: true (or AMASS_AI_CLASSIFIER_APPLIES=true) "+
			"to have it decide them, or decide them with amass review.")
		return err
	}

	decided, failed := 0, 0
	for _, id := range ids {
		a := answers[id]
		reviewer := review.ClassifierReviewer(a.Model)
		text, err := lenscli.Decide(ctx, g, j, lenscli.Choice{Decision: lenscli.DecisionApprove, ID: id, As: a.Kind,
			Reviewer: reviewer, Only: true})
		if err != nil {
			failed++
			_, _ = fmt.Fprintf(out, "  %s  %s: not decided: %v\n", id, a.Name, err)
			continue
		}
		decided++
		_, _ = fmt.Fprintf(out, "  %s  %s: %s (%d). %s\n", id, a.Name, a.Kind, a.Confidence,
			strings.TrimSpace(text))
	}
	_, err = fmt.Fprintf(out, "The name-kind classifier %s decided %d name proposal(s); %d could not be decided. "+
		"Retract any with amass review retract <id>.\n", status.Model, decided, failed)
	return err
}
