// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/fingerprint"
	"github.com/owasp-amass/amass/v6/internal/graph"
)

// classOfProduct returns the index of the class of the first product
// identified on a service whose web interface has an exposure class, with
// the product and what identified it, or -1.
func classOfProduct(rules exposureRules, svc ExposedService) (int, string) {
	for _, p := range svc.Identified {
		if p.Exposure == "" {
			continue
		}
		if i := slices.IndexFunc(rules.Classes, func(c exposureClassRule) bool { return c.Name == p.Exposure }); i >= 0 {
			return i, fmt.Sprintf("%s: %q", p.Product, p.Evidence)
		}
	}
	return -1, ""
}

// classOfService returns the index of the first class a service falls in,
// or -1.
func classOfService(rules exposureRules, svc ExposedService) int {
	for i, c := range rules.Classes {
		if slices.ContainsFunc(c.ServiceTypes, func(t string) bool { return strings.EqualFold(t, svc.ServiceType) }) {
			return i
		}
		for _, p := range svc.Ports {
			n, err := strconv.Atoi(strings.SplitN(p, "/", 2)[0])
			if err == nil && slices.Contains(c.Ports, n) {
				return i
			}
		}
	}

	return -1
}

// classOfTitle returns the index of the first class whose title patterns match
// the page title the probe stored for svc, and the title, or -1. The title is
// taken from the service's saved page body, so it needs no extra read and does
// not depend on how the title is stored for correlation.
func (s *scope) classOfTitle(rules exposureRules, svc graph.Asset) (int, string) {
	if !slices.ContainsFunc(rules.Classes, func(c exposureClassRule) bool {
		return len(c.titles) > 0
	}) {
		return -1, ""
	}

	title := fingerprint.PageTitle(graph.ContentString(svc, "output"))
	if title == "" {
		return -1, ""
	}
	for i, c := range rules.Classes {
		if slices.ContainsFunc(c.titles, func(re *regexp.Regexp) bool { return re.MatchString(title) }) {
			return i, title
		}
	}

	return -1, ""
}

// classifyTXT notes the TXT records stored for name that a class's TXT
// patterns match, while reads remain.
func (s *scope) classifyTXT(rules exposureRules, name graph.Asset, note func(int, string)) error {
	if s.spent() {
		return nil
	}

	s.report.Reads++
	records, err := graph.TXTValues(s.w.ctx, s.w.graph, name.ID)
	if err != nil {
		return err
	}
	for _, rec := range records {
		for i, c := range rules.Classes {
			if slices.ContainsFunc(c.txts, func(re *regexp.Regexp) bool { return re.MatchString(rec) }) {
				note(i, fmt.Sprintf("%s: %s", graph.FQDNName(name), rec))
				break
			}
		}
	}

	return nil
}

func serviceLabel(svc ExposedService) string {
	label := strings.Join(svc.Endpoints[:min(2, len(svc.Endpoints))], ", ")
	if len(svc.Ports) > 0 {
		label += " " + strings.Join(svc.Ports, ",")
	}
	if svc.ServiceType != "" {
		label += " " + svc.ServiceType
	}
	if len(svc.Identified) > 0 {
		label += " (" + strings.TrimSpace(svc.Identified[0].Product+" "+svc.Identified[0].Version) + ")"
	}

	return label
}
