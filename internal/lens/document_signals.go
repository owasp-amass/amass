// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// documentSignalsJSON defines what a document finding counts for (principle
// 8: every signal is data with its rationale).
var documentSignalsJSON = semantics.File("document_signals.json")

// DocumentSignal is one kind of document finding that counts as evidence for
// a relationship between two stored assets.
type DocumentSignal struct {
	ID                 string   `json:"id"`
	Title              string   `json:"title"`
	Predicates         []string `json:"predicates"`
	SubjectType        string   `json:"subject_type"`
	ObjectType         string   `json:"object_type"`
	Label              string   `json:"label"`
	Direction          string   `json:"direction"`
	Finds              string   `json:"finds"`
	Rationale          string   `json:"rationale"`
	Guards             []string `json:"guards"`
	CounterIndications []string `json:"counter_indications"`
}

// DocumentWeights are how much a document finding weighs: always a
// supporting signal, more when first-party or corroborated, never past Cap.
type DocumentWeights struct {
	Base               float64 `json:"base"`
	FirstPartyBonus    float64 `json:"first_party_bonus"`
	CorroborationBonus float64 `json:"corroboration_bonus"`
	Cap                float64 `json:"cap"`
	// CurrentYears is how old the newest document stating a finding may be
	// at full weight; past it the weight falls in a straight line to
	// AgedFactor of itself at DocumentStaleAge, when the document stops
	// counting. 0 leaves age out.
	CurrentYears float64 `json:"current_years,omitempty"`
	AgedFactor   float64 `json:"aged_factor,omitempty"`
}

type documentSignalCatalog struct {
	License string           `json:"_license"`
	About   string           `json:"_about"`
	Weights DocumentWeights  `json:"weights"`
	Signals []DocumentSignal `json:"signals"`
}

var loadDocumentSignals = sync.OnceValues(func() (documentSignalCatalog, error) {
	var c documentSignalCatalog
	if err := graph.DecodeStrict(documentSignalsJSON, &c); err != nil {
		return c, fmt.Errorf("document_signals.json: %w", err)
	}
	return c, validateDocumentSignals(c)
})

// validateDocumentSignals checks the catalog: weights that keep every
// document signal supporting, and signals whose predicates the document
// model reads, with the OAM relation the predicate catalog names for them.
func validateDocumentSignals(c documentSignalCatalog) error {
	w := c.Weights
	switch {
	case w.Base <= 0 || w.FirstPartyBonus < 0 || w.CorroborationBonus < 0:
		return errors.New("document_signals.json: weights must be positive")
	case w.Cap < w.Base || w.Cap > documentSupportingMax:
		return fmt.Errorf("document_signals.json: cap must be from base to %.2f, below every strong signal",
			documentSupportingMax)
	case w.CurrentYears < 0 || time.Duration(w.CurrentYears*float64(365*24*time.Hour)) >= DocumentStaleAge ||
		(w.CurrentYears > 0 && (w.AgedFactor <= 0 || w.AgedFactor > 1)):
		return errors.New("document_signals.json: current_years must be under the stale age, with an " +
			"aged_factor above 0 and at most 1")
	}

	rules := semantics.StatementPredicateRules()
	ids := map[string]bool{}
	predicates := map[string]bool{}
	for _, s := range c.Signals {
		switch {
		case s.ID == "" || ids[s.ID]:
			return fmt.Errorf("document_signals.json: missing or repeated id %q", s.ID)
		case s.Label == "" || (s.Direction != "forward" && s.Direction != "inverse"):
			return fmt.Errorf("document signal %s: a label and a forward or inverse direction are required", s.ID)
		case s.SubjectType == "" || s.ObjectType == "" || len(s.Predicates) == 0:
			return fmt.Errorf("document signal %s: predicates, subject_type and object_type are required", s.ID)
		case s.Title == "" || s.Rationale == "" || len(s.Guards) == 0:
			return fmt.Errorf("document signal %s: a title, rationale and guards are required", s.ID)
		}
		ids[s.ID] = true

		for _, name := range s.Predicates {
			p, ok := rules.Predicate(name)
			if !ok {
				return fmt.Errorf("document signal %s: unknown predicate %q", s.ID, name)
			}
			if predicates[name] {
				return fmt.Errorf("document signal %s: predicate %q is claimed twice", s.ID, name)
			}
			predicates[name] = true
			if !contains(p.SubjectTypes, s.SubjectType) || !contains(p.ObjectTypes, s.ObjectType) {
				return fmt.Errorf("document signal %s: %s does not relate %s to %s", s.ID, name, s.SubjectType,
					s.ObjectType)
			}
			if p.OAM != nil && (p.OAM.Label != s.Label || p.OAM.Direction != s.Direction) {
				return fmt.Errorf("document signal %s: %s is recorded as %s (%s), not %s (%s)", s.ID, name,
					p.OAM.Label, p.OAM.Direction, s.Label, s.Direction)
			}
		}
	}
	return nil
}

// documentSupportingMax is the most a document signal may weigh: below the
// weakest strong signal in the catalogs (0.35).
const documentSupportingMax = 0.3

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// DocumentSignals returns the document signal catalog.
func DocumentSignals() []DocumentSignal {
	c, err := loadDocumentSignals()
	if err != nil {
		panic(err)
	}
	return c.Signals
}

// DocumentSignalWeights returns how much document findings weigh.
func DocumentSignalWeights() DocumentWeights {
	c, err := loadDocumentSignals()
	if err != nil {
		panic(err)
	}
	return c.Weights
}

// documentSignalFor returns the signal a finding's predicate and types count
// for.
func documentSignalFor(predicate, subjectType, objectType string) (DocumentSignal, bool) {
	for _, s := range DocumentSignals() {
		if s.SubjectType == subjectType && s.ObjectType == objectType && contains(s.Predicates, predicate) {
			return s, true
		}
	}
	return DocumentSignal{}, false
}

// DocumentWeight is how much a document finding weighs: the base weight, the
// first-party bonus when the document is published on a domain the subject
// controls, the corroboration bonus when two or more distinct document
// versions state it, capped, and less as dated, the newest date of the
// documents stating it, ages past CurrentYears. An undated finding, or one
// that states history, is passed the zero time and keeps its weight.
func DocumentWeight(firstParty bool, versions int, dated time.Time) float64 {
	w := DocumentSignalWeights()
	v := w.Base
	if firstParty {
		v += w.FirstPartyBonus
	}
	if versions >= 2 {
		v += w.CorroborationBonus
	}
	return math.Min(v, w.Cap) * documentFreshness(w, dated, time.Now())
}
