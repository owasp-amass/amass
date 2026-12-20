// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

var productFingerprintsJSON = semantics.File("product_fingerprints.json")

type productFingerprint struct {
	Product      string   `json:"product"`
	Vendor       string   `json:"vendor"`
	Header       string   `json:"header,omitempty"`
	Banner       bool     `json:"banner,omitempty"`
	Title        bool     `json:"title,omitempty"`
	Body         bool     `json:"body,omitempty"`
	Cookie       bool     `json:"cookie,omitempty"`
	ServiceTypes []string `json:"service_types,omitempty"`
	Pattern      string   `json:"pattern"`
	Version      int      `json:"version"`
	// Library matches a client-side library a crawled page was found
	// running: the page's library property, a key and the version the
	// library reported ("jquery 3.6.0").
	Library bool `json:"library,omitempty"`
	// Exposure is the exposure.json class the product's web interface
	// falls in, when it is a console.
	Exposure string `json:"exposure,omitempty"`
	// StoredAs names the product of the vulnerability catalog that what
	// this fingerprint matches is stored as, when that is not Product: the
	// larger product a console or a feature is part of, or the one product
	// of several under a name that this pattern tells apart.
	StoredAs string `json:"stored_as,omitempty"`
	Source   string `json:"source"`
	re       *regexp.Regexp
}

type productFingerprints struct {
	License      string               `json:"_license"`
	About        string               `json:"_about"`
	Fingerprints []productFingerprint `json:"fingerprints"`
}

func (c productFingerprints) validate() error {
	for i, f := range c.Fingerprints {
		switch {
		case f.Product == "" || !strings.HasPrefix(f.Source, "https://"):
			return fmt.Errorf("fingerprint %d: product and a documentation source are required", i)
		case matchers(f) != 1:
			return fmt.Errorf("fingerprint %s: set exactly one of header, banner, title, body, cookie or library",
				f.Product)
		case f.Banner && len(f.ServiceTypes) == 0:
			return fmt.Errorf("fingerprint %s: a banner fingerprint names its service_types", f.Product)
		case f.Library && f.Version < 1:
			return fmt.Errorf("fingerprint %s: a library fingerprint captures the version", f.Product)
		}

		re, err := regexp.Compile("(?i)" + f.Pattern)
		if err != nil {
			return fmt.Errorf("fingerprint %s: %w", f.Product, err)
		}
		if f.Version < 0 || f.Version > re.NumSubexp() {
			return fmt.Errorf("fingerprint %s: version group %d is not in the pattern", f.Product, f.Version)
		}

		c.Fingerprints[i].re = re
		c.Fingerprints[i].Header = strings.ToLower(f.Header)
	}

	return nil
}

// matchers counts what a fingerprint matches: a header, the banner, the
// page title, the page body, a cookie's name or a library a page ran.
func matchers(f productFingerprint) int {
	n := 0
	for _, set := range []bool{f.Header != "", f.Banner, f.Title, f.Body, f.Cookie, f.Library} {
		if set {
			n++
		}
	}
	return n
}

var loadProductFingerprints = sync.OnceValue(func() productFingerprints {
	var c productFingerprints
	if err := graph.DecodeStrict(productFingerprintsJSON, &c); err != nil {
		panic("product_fingerprints.json: " + err.Error())
	}
	if err := c.validate(); err != nil {
		panic("product_fingerprints.json: " + err.Error())
	}

	return c
})

// IdentifiedProduct is software a service's stored response names, by a
// fingerprint. A lens computes it when asked; the engine stores the same
// identification as the service's Product assets (ServiceProducts).
type IdentifiedProduct struct {
	Product string `json:"product"`
	Vendor  string `json:"vendor,omitempty"`
	Version string `json:"version,omitempty"`
	// Evidence is the stored header or banner the fingerprint matched;
	// Source is the documentation the fingerprint cites.
	Evidence string `json:"evidence"`
	Source   string `json:"source"`
	// Exposure is the exposure class of the product's web interface.
	Exposure string `json:"exposure,omitempty"`
	// StoredAs is the product the engine stores for it when that is another
	// than Product: the larger product it is part of, as the vulnerability
	// data names it (a GlobalProtect portal is stored as PAN-OS).
	StoredAs string `json:"stored_as,omitempty"`
	// Distribution is the Linux distribution the same header or banner
	// names, whose data Family applies, and Package the distribution's
	// package version when the banner gives its revision.
	Distribution string `json:"distribution,omitempty"`
	Family       string `json:"distribution_family,omitempty"`
	Package      string `json:"package,omitempty"`
}

// Stored returns the product and version the engine stores for it. What is
// stored as another product is stored without a version: the version of a
// part is not its whole's.
func (p IdentifiedProduct) Stored() (product, version string) {
	if p.StoredAs != "" && !strings.EqualFold(p.StoredAs, p.Product) {
		return p.StoredAs, ""
	}
	return p.Product, p.Version
}

// Label names the product, its version and distribution.
func (p IdentifiedProduct) Label() string {
	l := strings.TrimSpace(p.Product + " " + p.Version)
	switch {
	case p.Package != "" && p.Distribution != "":
		l += " (" + p.Distribution + " package " + p.Package + ")"
	case p.Distribution != "":
		l += " (" + p.Distribution + ")"
	}

	return l
}

// identifyProducts matches a service's stored response headers and banner
// against the fingerprint catalog.
func identifyProducts(svc graph.Asset) []IdentifiedProduct {
	return identifyProductsIn(graph.ContentString(svc, "service_type"), graph.ContentString(svc, "output"),
		serviceAnswer(svc))
}

// identifyProductsIn matches an answer's headers and cookies and a service's
// banner output against the fingerprint catalog. A crawled answer has
// headers and no output.
func identifyProductsIn(serviceType, output string, answer httpAnswer) []IdentifiedProduct {
	banner := strings.TrimSpace(strings.SplitN(output, "\n", 2)[0])
	title := fingerprint.PageTitle(output)

	var out []IdentifiedProduct
	seen := map[string]bool{}
	// the products whose fingerprints disagree on what they are stored as
	split := map[string]bool{}
	add := func(fp productFingerprint, value string) {
		m := fp.re.FindStringSubmatch(value)
		if m == nil {
			return
		}

		p := IdentifiedProduct{Product: fp.Product, Vendor: fp.Vendor, Evidence: value, Source: fp.Source,
			Exposure: fp.Exposure, StoredAs: fp.StoredAs}
		if fp.Version > 0 {
			p.Version = m[fp.Version]
		}
		// a distribution counts only when the same header or banner names it
		if name, family, rev := identifyDistribution(value, p.Version); name != "" {
			p.Distribution, p.Family = name, family
			if rev != "" && p.Version != "" {
				p.Package = p.Version + "-" + rev
			}
		}

		key := p.Product + "|" + p.Version
		if seen[key] {
			keepOf(out, p, split)
			return
		}
		// A versioned match replaces an unversioned one of the same product.
		for i, o := range out {
			if o.Product == p.Product && o.Version == "" && p.Version != "" {
				// what the replaced match said it is stored as is kept
				if p.StoredAs == "" {
					p.StoredAs = o.StoredAs
				} else if o.StoredAs != "" && o.StoredAs != p.StoredAs {
					split[p.Product] = true
				}
				out = slices.Delete(out, i, i+1)
				break
			}
			if o.Product == p.Product && p.Version == "" {
				keepOf(out, p, split)
				return
			}
		}
		if split[p.Product] {
			p.StoredAs = ""
		}

		seen[key] = true
		out = append(out, p)
	}

	for _, fp := range loadProductFingerprints().Fingerprints {
		switch {
		case fp.Header != "":
			for _, v := range answer.Header[fp.Header] {
				add(fp, strings.TrimSpace(v))
			}
		case fp.Banner && banner != "" && slices.Contains(fp.ServiceTypes, serviceType):
			add(fp, banner)
		case fp.Title && title != "":
			add(fp, title)
		case fp.Body:
			// the evidence is the part of the page that matched
			if m := fp.re.FindString(output); m != "" {
				add(fp, m)
			}
		case fp.Cookie:
			for _, c := range answer.cookies() {
				add(fp, c.Name)
			}
		}
	}

	return out
}

// libraryProducts returns the products the catalog's library fingerprints
// read in the libraries a crawled page was found running (the values of
// its library property), each product and version once. The value is the
// evidence: what the library reported of itself in the running page.
func libraryProducts(libraries []string) []IdentifiedProduct {
	var out []IdentifiedProduct
	for _, fp := range loadProductFingerprints().Fingerprints {
		if !fp.Library {
			continue
		}
		for _, value := range libraries {
			m := fp.re.FindStringSubmatch(value)
			if m == nil {
				continue
			}
			p := IdentifiedProduct{Product: fp.Product, Vendor: fp.Vendor, Version: m[fp.Version], Evidence: value,
				Source: fp.Source}
			if !slices.ContainsFunc(out, func(o IdentifiedProduct) bool {
				return o.Product == p.Product && o.Version == p.Version
			}) {
				out = append(out, p)
			}
		}
	}
	return out
}

// keepOf gives the product already identified what another fingerprint of
// it adds: its exposure class, so a console a cookie named first still
// lands in its class when its title names it too, and the product it is
// stored as. Fingerprints that name different products to store it as
// leave it with none (split), since the evidence does not say which.
func keepOf(out []IdentifiedProduct, p IdentifiedProduct, split map[string]bool) {
	for i := range out {
		if out[i].Product != p.Product {
			continue
		}
		if out[i].Exposure == "" {
			out[i].Exposure = p.Exposure
		}
		switch {
		case split[p.Product] || p.StoredAs == "":
		case out[i].StoredAs == "":
			out[i].StoredAs = p.StoredAs
		case out[i].StoredAs != p.StoredAs:
			split[p.Product] = true
		}
		if split[p.Product] {
			out[i].StoredAs = ""
		}
	}
}
