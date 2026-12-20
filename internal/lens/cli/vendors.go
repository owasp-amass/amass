// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	dnssd "github.com/owasp-amass/amass/v5/engine/plugins/service_discovery/dns"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// listVendors prints the outside parties a domain (-d) and its
// organization's assets depend on, with what the domain's own DNS records
// and documents name; or those of an organization's (-org) assets. It
// reads only.
func listVendors(ctx context.Context, g groupGraph, domain, org string, limits lens.LensLimits, format string,
	explicit bool, out io.Writer) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(domain) == "" && strings.TrimSpace(org) == "" {
		return errors.New("-d or -org required")
	}
	root, err := groupRoot(ctx, g, domain, org)
	if err != nil {
		return err
	}

	var r lens.ThirdPartyReport
	if root.Type == "FQDN" {
		r, err = lens.FindVendors(ctx, g, oamrepo.Catalog{}, root,
			lens.VendorOptions{KnownVerification: dnssd.IsVerificationRecord, Limits: limits})
	} else {
		r, err = lens.SearchThirdPartiesWithin(ctx, g, oamrepo.Catalog{}, root, limits)
	}
	if err != nil {
		return err
	}

	switch {
	case !explicit || format == "text":
		_, err := fmt.Fprint(out, lens.FormatVendorReport(r))
		return err
	case format == "json":
		return writeJSON(out, r)
	}

	return fmt.Errorf("vendors format %q: use text or json", format)
}
