// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// DNSSEC findings of the domains lens.
const (
	DomainDNSSECWeak = "weak_dnssec_algorithm"
	DomainDSSHA1     = "weak_ds_digest"
	// dnssecDelegationProp on an apex says whether its parent answered with
	// DS records (signed) or with none (unsigned), as the DNS collector found.
	dnssecDelegationProp = "dnssec_delegation"
	dnssecSigned         = "signed"
)

// dnssecRules are the DNSSEC algorithms and DS digest types not to sign with
// (domains.json dnssec).
type dnssecRules struct {
	WeakAlgorithms []dnssecNumber `json:"weak_algorithms"`
	WeakDigests    []dnssecNumber `json:"weak_digests"`
	Source         string         `json:"source"`
}

type dnssecNumber struct {
	Number int    `json:"number"`
	Name   string `json:"name"`
}

func (r dnssecRules) valid() bool {
	return len(r.WeakAlgorithms) > 0 && len(r.WeakDigests) > 0 && strings.HasPrefix(r.Source, "https://")
}

// weakName returns the name of a number in list, and whether it is listed.
func weakName(list []dnssecNumber, n int) (string, bool) {
	for _, w := range list {
		if w.Number == n {
			return w.Name, true
		}
	}
	return "", false
}

// readApexDNS fills e from the apex name's stored DNS evidence: the servers
// that answered a zone transfer, its DS records, and whether its delegation
// is signed, which, as DNS answered it, overrides what the registration
// record says.
func (s *scope) readApexDNS(e *DomainEntry, id string) {
	evidence, err := s.w.graph.Evidence(s.w.ctx, id, 100)
	if err != nil {
		return
	}
	e.ZoneTransfer = propertyValues(evidence, "zone_transfer")
	sort.Strings(e.ZoneTransfer)
	e.DS = graph.RecordValues(evidence, graph.RRTypeDS)
	if v := latestPropertyValue(evidence, dnssecDelegationProp); v != "" {
		signed := v == dnssecSigned
		e.DNSSEC = &signed
	}
}

// latestPropertyValue returns the value of the most recently seen stored
// simple property named name, or "".
func latestPropertyValue(evidence []graph.Evidence, name string) string {
	var value string
	var seen graph.Evidence
	for _, e := range evidence {
		data, err := json.Marshal(e.Property)
		if err != nil {
			continue
		}
		var p struct {
			Name  string `json:"property_name"`
			Value string `json:"property_value"`
		}
		if json.Unmarshal(data, &p) != nil || !strings.EqualFold(p.Name, name) || p.Value == "" {
			continue
		}
		if value == "" || e.LastSeen.After(seen.LastSeen) {
			value, seen = p.Value, e
		}
	}
	return value
}

// dnssecFindings reports a domain that is not signed, and a signed domain
// whose DS records all use a weak algorithm or all use a weak digest type.
// Old DS records stay stored after a key rollover, so a domain is reported
// only when none of its records uses a sound value.
func dnssecFindings(e DomainEntry, r dnssecRules) []DomainFinding {
	if e.DNSSEC == nil {
		return nil
	}
	if !*e.DNSSEC {
		return []DomainFinding{{Kind: DomainNoDNSSEC, Domain: e.Domain, Detail: "not signed with DNSSEC"}}
	}

	var algs, digests []string
	weakAlg, weakDigest, parsed := true, true, false
	for _, ds := range e.DS {
		f := strings.Fields(ds)
		if len(f) < 4 {
			continue
		}
		alg, err1 := strconv.Atoi(f[1])
		digest, err2 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil {
			continue
		}
		parsed = true
		if name, ok := weakName(r.WeakAlgorithms, alg); ok {
			graph.AddUnique(&algs, fmt.Sprintf("%d (%s)", alg, name))
		} else {
			weakAlg = false
		}
		if name, ok := weakName(r.WeakDigests, digest); ok {
			graph.AddUnique(&digests, fmt.Sprintf("%d (%s)", digest, name))
		} else {
			weakDigest = false
		}
	}
	if !parsed {
		return nil
	}

	var out []DomainFinding
	if weakAlg {
		out = append(out, DomainFinding{Kind: DomainDNSSECWeak, Domain: e.Domain,
			Detail: fmt.Sprintf("its DS records name only DNSSEC algorithm %s, which should no longer sign "+
				"zones (%s)", strings.Join(algs, ", "), r.Source)})
	}
	if weakDigest {
		out = append(out, DomainFinding{Kind: DomainDSSHA1, Domain: e.Domain,
			Detail: fmt.Sprintf("its DS records use only digest type %s, which must not be used for "+
				"delegations (%s)", strings.Join(digests, ", "), r.Source)})
	}
	return out
}
