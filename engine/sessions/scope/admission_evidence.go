// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"fmt"
	"strings"

	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/voices"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// automaticTieRationale is why the policy refuses an organization tied only
// to assets admitted automatically.
const automaticTieRationale = "the organization is tied to the scope only through assets admitted automatically; " +
	"it is admitted once a person approves one of them"

// restsOnAutomatic reports whether the request is for an organization whose
// every piece of evidence is an association with an in-scope asset that the
// scope admitted automatically, not one it was given, one a person
// approved, or one it admitted by matching.
func (s *Scope) restsOnAutomatic(req *et.AdmissionRequest) bool {
	if _, ok := req.Entity.Asset.(*oamorg.Organization); !ok || personApproved(req) || len(req.Evidence) == 0 {
		return false
	}
	for _, ev := range req.Evidence {
		if ev.Signal != et.SignalAssociation || len(ev.Cites) == 0 || ev.Cites[0] == nil ||
			ev.Cites[0].Asset == nil || !s.admittedAutomatically(ev.Cites[0].Asset) {
			return false
		}
	}
	return true
}

// admittedAutomatically reports whether the scope admitted the asset by a
// rule or a decider, without a person's approval: not by matching, and
// not as part of the scope it was given.
func (s *Scope) admittedAutomatically(a oam.Asset) bool {
	s.adm.Lock()
	defer s.adm.Unlock()
	e, ok := s.adm.byAsset[admissionKey(a)]
	return ok && e.decision.Outcome == et.Admitted && e.decision.DecidedBy != "matching" &&
		!personApproved(e.decision.Request)
}

// forgetEvidence lets the asset's next request be decided again whatever
// its evidence, as when what it rests on is approved later.
func (s *Scope) forgetEvidence(key string) {
	s.adm.Lock()
	defer s.adm.Unlock()
	if e, ok := s.adm.byAsset[key]; ok {
		e.seen = map[string]bool{}
	}
}

// personApproved reports whether the request carries a person's approval.
func personApproved(req *et.AdmissionRequest) bool {
	for _, ev := range req.Evidence {
		if ev.Signal == et.SignalReviewApproved {
			return true
		}
	}
	return false
}

// evidenceVerdict admits an asset on strong evidence whose confidence meets
// the policy: the confidence the configuration gives the asset's type for the
// transformation or plugin that reached it. Supporting evidence alone is left
// for review. Strong evidence that says who is speaking (AssertedBy) is
// weighed by the admission rule (voices.Decide): an authority's or both
// sides' admits alone, any other needs a second party (which a public
// source is not to the candidate), and one party's word
// is left for review. Strong evidence that names nobody is a rule or a
// decision, and admits as before.
func (s *Scope) evidenceVerdict(req *et.AdmissionRequest) et.AdmissionVerdict {
	var strong []string
	var spoken []voices.Voice
	var ruled, negative bool
	for _, ev := range req.Evidence {
		switch ev.Strength {
		case et.StrengthNegative:
			negative = true
			continue
		case et.StrengthStrong:
			strong = append(strong, ev.Signal)
			ruled = ruled || ev.AssertedBy == ""
		}
		if ev.AssertedBy != "" {
			spoken = append(spoken, voices.Voice{Signal: ev.Signal, By: ev.AssertedBy,
				Strong: ev.Strength == et.StrengthStrong})
		}
	}
	if len(strong) == 0 {
		return et.AdmissionVerdict{Outcome: et.Rejected, Confidence: req.Confidence,
			Rationale: "only supporting evidence; left for review"}
	}
	if !ruled {
		if v := voices.Decide(spoken, negative); !v.Admits {
			return et.AdmissionVerdict{Outcome: et.Rejected, Confidence: req.Confidence,
				Rationale: v.Reason + "; left for review"}
		}
	}

	// Strong evidence with no score is a rule (a registrant's organization,
	// an in-scope AS's announcement): it counts as certain, and only a policy
	// that never admits refuses it.
	conf := req.Confidence
	if conf == 0 {
		conf = 100
	}
	if need := req.PolicyConfidence; need > 0 && conf < need {
		return et.AdmissionVerdict{Outcome: et.Rejected, Confidence: conf,
			Rationale: fmt.Sprintf("confidence %d is below the policy's %d", conf, need)}
	}
	return et.AdmissionVerdict{Outcome: et.Admitted, Confidence: conf,
		Rationale: "strong evidence: " + strings.Join(strong, ", ")}
}

// via names how a request's asset was reached, for a rationale.
func via(req *et.AdmissionRequest) string {
	if req.Via != "" {
		return req.Via
	}
	return string(req.Entity.Asset.AssetType())
}

// policyConfidence is the confidence the configuration requires to admit an
// asset of the type reached through via (a plugin name or a target type):
// the TYPE->via transformation's, then the type's own, or -1.
func (s *Scope) policyConfidence(atype oam.AssetType, via string) int {
	if s.Session == nil || s.Session.Config() == nil {
		return -1
	}
	t := string(atype)
	matches, err := s.Session.Config().CheckTransformations(t, t, via)
	if err != nil || matches == nil {
		return -1
	}
	if via != "" {
		if conf := matches.Confidence(via); conf > 0 {
			return conf
		}
	}
	if conf := matches.Confidence(t); conf > 0 {
		return conf
	}
	return -1
}
