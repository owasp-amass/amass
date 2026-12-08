// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// unvettedJudge tells the evidence chains whose own side lies only in
// domains the expansion admitted without a person (WithUnvetted) from those
// that reach a domain the caller named or a person approved.
type unvettedJudge struct {
	ctx           context.Context
	g             graph.Graph
	unvetted, own []string
	hosts         map[string]string
}

func newUnvettedJudge(ctx context.Context, g graph.Graph, unvetted, own []string) *unvettedJudge {
	var vetted []string
	for _, d := range own {
		if !withinAny(d, unvetted) {
			vetted = append(vetted, d)
		}
	}
	return &unvettedJudge{ctx: ctx, g: g, unvetted: unvetted, own: vetted, hosts: map[string]string{}}
}

// host is the host name an evidence asset stands for: a URL's host, an
// FQDN's name, a domain registration's domain, the name a service listens
// on (FQDN --port--> Service); empty for any other asset.
func (j *unvettedJudge) host(id, typ string) string {
	switch typ {
	case "URL", "FQDN", "DomainRecord", "Service":
	default:
		return ""
	}
	if h, ok := j.hosts[id]; ok {
		return h
	}
	var h string
	if typ == "Service" {
		if ports, err := j.g.Edges(j.ctx, id, "in", "port", time.Time{}); err == nil {
			for _, pe := range ports {
				if a, err := j.g.GetAsset(j.ctx, pe.FromID); err == nil && a.Type == "FQDN" {
					h = graph.FQDNName(a)
					break
				}
			}
		}
	} else if a, err := j.g.GetAsset(j.ctx, id); err == nil {
		switch a.Type {
		case "URL":
			h = graph.ContentString(a, "host")
		case "FQDN":
			h = graph.FQDNName(a)
		case "DomainRecord":
			h = graph.ContentString(a, "domain")
		}
	}
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	j.hosts[id] = h
	return h
}

// unvettedOnly reports whether a chain's own side is only in unvetted
// domains: it reaches one and no domain the caller named or a person
// approved.
func (j *unvettedJudge) unvettedOnly(chain []graph.WitnessEdge) bool {
	reached := false
	for _, e := range chain {
		for _, end := range [][2]string{{e.FromID, e.FromType}, {e.ToID, e.ToType}} {
			h := j.host(end[0], end[1])
			switch {
			case h == "":
			case withinAny(h, j.own):
				return false
			case withinAny(h, j.unvetted):
				reached = true
			}
		}
	}
	return reached
}

// unvetted returns the candidate's strong signals among ids all of
// whose evidence chains rest only on unvetted domains.
func (s signalChains) unvetted(j *unvettedJudge, candidate string, ids []string,
	lookup func(string) (OwnershipSignal, bool)) []string {
	if j == nil || len(j.unvetted) == 0 {
		return nil
	}
	var out []string
	for _, id := range ids {
		def, ok := lookup(id)
		chains := s[candidate+"\x00"+id]
		if !ok || def.Strength != StrengthStrong || len(chains) == 0 {
			continue
		}
		only := true
		for _, c := range chains {
			if !j.unvettedOnly(c) {
				only = false
				break
			}
		}
		if only {
			out = append(out, id)
		}
	}
	return out
}

// vettedApexes are the organization's apex domains (by asset ID) that are
// not among the unvetted domains: those the run started from, those a person
// approved, and those whose registration names the organization.
func vettedApexes(ctx context.Context, g graph.Graph, apexes, unvetted []string) []string {
	if len(unvetted) == 0 {
		return apexes
	}
	var out []string
	for _, id := range apexes {
		a, err := g.GetAsset(ctx, id)
		if err != nil || !withinAny(graph.FQDNName(a), unvetted) {
			out = append(out, id)
		}
	}
	return out
}

// onlyUnvetted reports whether every signal of the candidate, strong or
// not, rests only on unvetted domains: it was found through nothing but what
// the expansion admitted by itself.
func (s signalChains) onlyUnvetted(j *unvettedJudge, candidate string, ids []string) bool {
	if j == nil || len(j.unvetted) == 0 || len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		chains := s[candidate+"\x00"+id]
		if len(chains) == 0 {
			return false
		}
		for _, c := range chains {
			if !j.unvettedOnly(c) {
				return false
			}
		}
	}
	return true
}
