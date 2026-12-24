// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// familyGraph is what the family lens needs: the graph and a way to find
// the domain's FQDN.
type familyGraph interface {
	graph.Graph
	graph.AssetResolver
}

// familyDomain is the domain the family lens starts from for an
// organization (-org): the registered domain of its stored website, when
// it has one. With several, the user names one with -d.
func familyDomain(ctx context.Context, g groupGraph, domain, org string) (string, error) {
	if strings.TrimSpace(org) == "" {
		return domain, nil
	}
	root, err := groupRoot(ctx, g, domain, org)
	if err != nil {
		return "", err
	}
	return WebsiteDomain(ctx, g, root)
}

// WebsiteDomain is the registered domain of an organization's stored
// website, for a lens that starts from a domain.
func WebsiteDomain(ctx context.Context, g graph.Graph, root graph.Asset) (string, error) {
	edges, err := g.Edges(ctx, root.ID, "out", "website", time.Time{})
	if err != nil {
		edges = nil
	}
	var domains []string
	for _, e := range edges {
		site, err := g.GetAsset(ctx, e.ToID)
		if err != nil {
			continue
		}
		host := graph.FQDNName(site)
		if site.Type == "URL" {
			if u, err := url.Parse(graph.ContentString(site, "url")); err == nil {
				host = u.Hostname()
			}
		}
		if d := graph.RegisteredDomain(strings.ToLower(host)); d != "" && !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	switch len(domains) {
	case 0:
		return "", fmt.Errorf("%s has no stored website, so there is no domain to start from: name one of its "+
			"domains instead", graph.AssetLabel(root))
	case 1:
		return domains[0], nil
	}
	slices.Sort(domains)
	return "", fmt.Errorf("%s has websites on %d domains: name one of %s instead", graph.AssetLabel(root),
		len(domains), strings.Join(domains, ", "))
}

// listFamily prints the organizations tied to a domain, how each relates
// to its main organization, and the networks and registered domains that
// serve them. Departments and same-institution organizations are recorded
// in the journal as proposals; nothing in the Asset Database changes.
func listFamily(ctx context.Context, g familyGraph, domain string, j *review.Journal, format string, explicit bool,
	out, errout io.Writer) error {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return errors.New("-domain required")
	}

	res, err := g.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: domain}, 2)
	if err != nil {
		return err
	}
	if len(res.Candidates) != 1 {
		return fmt.Errorf("%s is not a stored domain name", domain)
	}

	r, err := lens.FindOrganizationFamily(ctx, g, res.Candidates[0].Asset)
	if err != nil {
		return err
	}
	if j != nil {
		if err := recordFamily(j, r, errout); err != nil {
			return err
		}
	}

	switch {
	case !explicit || format == "text":
		_, err := fmt.Fprint(out, lens.FormatFamilyReport(r))
		return err
	case format == "json":
		return writeJSON(out, r)
	}

	return fmt.Errorf("family format %q: use text or json", format)
}

// recordFamily records a family's departments and same-institution
// organizations as proposals.
func recordFamily(j *review.Journal, r lens.FamilyReport, errout io.Writer) error {
	units, merges, err := review.SubmitFamily(j, r)
	if err != nil {
		return err
	}
	if units+merges > 0 {
		_, _ = fmt.Fprintf(errout, "%d department and %d merge proposal(s) recorded in %s; review with "+
			"`amass review proposals`\n", units, merges, j.Path)
	}

	return nil
}
