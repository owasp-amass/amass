// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"slices"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// ExportFindings gives the report's findings as the records amass export
// writes: one for each vulnerability a finding rests on, else one for each
// asset it names, else one for the finding itself. A finding an attack rule
// reads carries the rule's step, tactic, techniques and fix, and is as
// severe as the rule rates it likely; one no rule reads is information.
func (r Report) ExportFindings(c Catalog, at time.Time) []export.Finding {
	subject := graph.AssetLabel(r.Root)
	stamp := at.UTC().Format(time.RFC3339)
	var out []export.Finding
	for _, f := range r.Findings {
		// recordOf is the finding's record as the kind given: a CVE of
		// software with a known exploited one is not itself known exploited
		recordOf := func(kind string) export.Finding {
			rec := export.Finding{Schema: export.FindingSchema, Time: stamp, Subject: subject, SubjectType: r.Root.Type,
				Lens: f.Lens, Kind: kind, Title: export.KindTitle(kind), Severity: export.SeverityInfo,
				Detail: f.Detail}
			if rule, read, ok := c.reader(Finding{Lens: f.Lens, Kind: kind}); ok {
				rec.Severity = read.Likelihood
				rec.AttackStep, rec.Tactic, rec.Fix = rule.Title, rule.Tactic, rule.Fix
				for _, t := range rule.Techniques {
					rec.Techniques = append(rec.Techniques, t.ID)
				}
			}
			return rec
		}
		base := recordOf(f.Kind)
		var evidence [][]string
		for _, t := range f.Targets {
			if p := t.path(); len(p) > 0 {
				evidence = append(evidence, p)
			}
		}

		switch {
		case len(f.Vulns) > 0:
			for _, v := range f.Vulns {
				rec := base
				if f.Kind == kindKnownExploited && !v.KEV {
					rec = recordOf(kindCVE)
				}
				rec.Asset, rec.AssetType, rec.Via, rec.Evidence = v.Software, "Product", v.Where, evidence
				rec.Vulnerability, rec.CVSS, rec.KnownExploited, rec.Software = v.ID, v.Score, v.KEV, v.Software
				if v.Description != "" {
					rec.Detail = v.Description
				}
				out = append(out, rec)
			}
		case len(f.Targets) > 0:
			for _, t := range f.Targets {
				rec := base
				rec.Asset, rec.AssetType, rec.AssetID = t.Name, t.Type, t.ID
				if p := t.path(); len(p) > 0 {
					rec.Evidence = [][]string{p}
				}
				if len(t.Via) > 0 {
					rec.Via = t.Via[len(t.Via)-1].Name
				}
				out = append(out, rec)
			}
			// a lens names a few of many: the rest are counted
			if more := f.Count - len(f.Targets); more > 0 {
				rec := base
				rec.Count = more
				out = append(out, rec)
			}
		default:
			base.Count = f.Count
			out = append(out, base)
		}
	}
	return out
}

// TechniqueNames gives the name of each ATT&CK technique the rules cite,
// by its ID.
func (c Catalog) TechniqueNames() map[string]string {
	out := map[string]string{}
	for _, rule := range c.Rules {
		for _, t := range rule.Techniques {
			if t.Name != "" {
				out[t.ID] = t.Name
			}
		}
	}
	return out
}

// TechniqueTactics gives the ATT&CK tactics each technique the rules cite
// belongs to, by the technique's ID, as the table of ATT&CK has them
// (semantics.ATTACK): the technique's own, which need not be the tactic
// of the rule that cites it. A tactic a rule cites by ID is not a
// technique and has no entry.
func (c Catalog) TechniqueTactics() map[string][]string {
	listed := semantics.ATTACK().Techniques
	out := map[string][]string{}
	for _, rule := range c.Rules {
		for _, t := range rule.Techniques {
			if technique, ok := listed[t.ID]; ok {
				out[t.ID] = technique.Tactics
			}
		}
	}
	return out
}

// reader is the first rule that reads the finding, with how it reads it.
func (c Catalog) reader(f Finding) (Rule, Read, bool) {
	for _, rule := range c.Rules {
		for _, read := range rule.Reads {
			if read.Lens == f.Lens && (len(read.Kinds) == 0 || slices.Contains(read.Kinds, f.Kind)) {
				return rule, read, true
			}
		}
	}
	return Rule{}, Read{}, false
}
