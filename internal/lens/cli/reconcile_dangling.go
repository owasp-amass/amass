// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/semantics/cloudranges"
)

// rangedSource is an account whose addresses come from a provider's
// published ranges, which the dangling check reads: the key the provider
// is known by in internal/semantics/cloud_providers.json.
type rangedSource interface {
	provider() string
}

func (s *awsIPsSource) provider() string    { return "aws" }
func (s *azureIPsSource) provider() string  { return "azure" }
func (s *googleIPsSource) provider() string { return "gcp" }

// customerService says which of a provider's published ranges hand out
// the addresses a customer's account holds, so that an address the
// account does not hold may be given to another customer. A range of a
// shared front (a CDN, a global accelerator, a managed service's tag) is
// not one: its addresses answer for many customers and are never held.
var customerService = map[string]func(cloudranges.Prefix) bool{
	"aws": func(p cloudranges.Prefix) bool { return p.Service == "EC2" },
	"gcp": func(cloudranges.Prefix) bool { return true },
	// AzureCloud's regional tags carry no service; every tagged service's
	// ranges are taken out of them (providerRanges)
	"azure": func(p cloudranges.Prefix) bool { return p.Service == "" },
}

// rangesTimeout bounds the download of a provider's ranges, and
// maxRanges its size.
const (
	rangesTimeout = 2 * time.Minute
	maxRanges     = 64 << 20
)

// fetchRanges downloads a published list; a test sets its own.
var fetchRanges = func(ctx context.Context, address string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, rangesTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "amass-reconcile")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", address, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRanges+1))
	if err == nil && len(data) > maxRanges {
		err = fmt.Errorf("%s is larger than %d MB", address, maxRanges>>20)
	}
	return data, err
}

// providerRanges reads a provider's published ranges and says of an
// address whether one of its customers' ranges holds it, and where.
func providerRanges(ctx context.Context, key string) (inventory.InRange, error) {
	p, ok := cloudranges.ProviderByKey(key)
	keep := customerService[key]
	if !ok || keep == nil {
		return nil, fmt.Errorf("no published ranges are known for %q", key)
	}
	customers, shared := cloudranges.NewMatcher(), cloudranges.NewMatcher()
	for _, feed := range p.Feeds {
		data, err := fetchRanges(ctx, feed.URL)
		if err == nil && feed.LinkPattern != "" {
			var link string
			if link, err = cloudranges.FeedLink(feed, data); err == nil {
				data, err = fetchRanges(ctx, link)
			}
		}
		if err != nil {
			return nil, err
		}
		prefixes, err := cloudranges.ParseFeed(feed, data)
		if err != nil {
			return nil, err
		}
		var mine, others []cloudranges.Prefix
		for _, pre := range prefixes {
			if keep(pre) {
				mine = append(mine, pre)
			} else {
				others = append(others, pre)
			}
		}
		customers.Add(p, mine)
		if key == "azure" {
			shared.Add(p, others)
		}
	}
	return func(a netip.Addr) (string, bool) {
		m, ok := customers.Match(a)
		if !ok {
			return "", false
		}
		if _, front := shared.Match(a); front {
			return "", false
		}
		return strings.TrimSpace(p.Organization + " " + m.Region + " " + m.Service), true
	}, nil
}

// reconcileDangling finds, for an account whose addresses come from a
// provider's ranges, the subject's names that point at an address of
// those ranges the account does not hold. When the ranges cannot be
// read, it says so and finds none: the rest of the comparison stands.
func reconcileDangling(ctx context.Context, source inventorySource, account inventory.File, held inventory.Held,
	opt inventory.Options, errout io.Writer) []export.Difference {
	ranged, ok := source.(rangedSource)
	if !ok || !account.Owned {
		return nil
	}
	inRange, err := providerRanges(ctx, ranged.provider())
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		_, _ = fmt.Fprintf(errout, "The dangling check was not made: the provider's published ranges could not "+
			"be read (%v)\n", err)
		return nil
	}
	found := inventory.Dangling(account, held, inRange, opt)
	_, _ = fmt.Fprintf(errout, "  Dangling: %d addresses the subject's names point at are in the provider's "+
		"ranges and not held by the account\n", len(found))
	return found
}
