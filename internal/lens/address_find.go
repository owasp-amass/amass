// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// ErrAddressNotStored says no stored street address is written as given.
var ErrAddressNotStored = errors.New("not a stored street address")

// FindAddress finds a stored street address: by its ID, or by the address
// as it is written. A stored address is kept in a standard form, in
// capitals ("100 MAIN ST, ANYTOWN, NY 13500, US"), so the address is tried
// as given and then in capitals with its spacing tidied. Several matches
// are returned for the caller to choose from.
func FindAddress(ctx context.Context, g graph.Graph, text string) (graph.Asset, []graph.Asset, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return graph.Asset{}, nil, errors.New("a street address, or its ID, is required")
	}
	if a, err := g.GetAsset(ctx, text); err == nil {
		if a.Type != "StreetAddress" {
			return graph.Asset{}, nil, fmt.Errorf("%s is a %s, not a street address", text, a.Type)
		}
		return a, nil, nil
	}

	resolver, ok := g.(graph.AssetResolver)
	if !ok {
		return graph.Asset{}, nil, errors.New("the database cannot look up addresses")
	}
	tidy := strings.Join(strings.Fields(strings.ReplaceAll(text, " ,", ",")), " ")
	for _, form := range []string{text, strings.ToUpper(tidy)} {
		res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "StreetAddress", Field: "address", Value: form}, 10)
		if err != nil {
			return graph.Asset{}, nil, err
		}
		switch len(res.Candidates) {
		case 0:
			continue
		case 1:
			return res.Candidates[0].Asset, nil, nil
		}
		var out []graph.Asset
		for _, c := range res.Candidates {
			out = append(out, c.Asset)
		}
		return graph.Asset{}, out, nil
	}
	return graph.Asset{}, nil, fmt.Errorf("%q is %w; addresses are stored in a standard form, such as 100 MAIN ST, "+
		"ANYTOWN, NY 13500, US (amass enum -address looks a new one up)", text, ErrAddressNotStored)
}

// Text writes the view for a terminal.
func (v AddressView) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "At %s\n", v.Address)
	if p := v.Position; p != nil {
		fmt.Fprintf(&b, "  On the map at %.5f, %.5f", p.Latitude, p.Longitude)
		if len(p.Sources) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(p.Sources, ", "))
		}
		b.WriteString("\n")
	} else {
		b.WriteString("  Not yet placed on the map\n")
	}

	switch {
	case v.Total == 0:
		b.WriteString("\nNo organization is listed at this address yet.\n")
		return b.String()
	case v.Shared:
		fmt.Fprintf(&b, "\nA shared address: %d organizations are tied to it, more than the %d one address holds "+
			"(an accountant's or a registered agent's, say). None is taken for its own, and their domains are not "+
			"weighed.\n", v.Total, v.SharedLimit)
	default:
		fmt.Fprintf(&b, "\n%d organization%s listed at it:\n", v.Total, orgsAre(v.Total))
	}

	for _, o := range v.Orgs {
		name := o.Name
		if name == "" {
			name = o.ID
		}
		if o.Principal {
			name += " (its own address)"
		}
		fmt.Fprintf(&b, "\n  %s\n", name)
		if len(o.Sources) > 0 {
			fmt.Fprintf(&b, "    listed by %s\n", strings.Join(o.Sources, ", "))
		}
		for _, id := range o.Identifiers {
			fmt.Fprintf(&b, "    %s %s\n", id.Type, id.ID)
		}
		for _, w := range o.Websites {
			if w.Page != "" {
				fmt.Fprintf(&b, "    website %s (listed: a candidate only)\n", w.Host)
			} else {
				fmt.Fprintf(&b, "    website %s\n", w.Host)
			}
		}
		if len(o.Domains) > 0 {
			fmt.Fprintf(&b, "    domains %s\n", strings.Join(o.Domains, ", "))
		}
	}
	if v.Truncated {
		fmt.Fprintf(&b, "\nThe first %d of %d organizations are listed.\n", len(v.Orgs), v.Total)
	}
	return b.String()
}

func orgsAre(n int) string {
	if n == 1 {
		return " is"
	}
	return "s are"
}
