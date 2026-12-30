// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cloudranges

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// parsers reads each provider feed format into attributed prefixes. A format
// named in the catalog must have a parser here; the field names each parser
// reads are the provider's own published schema, cited in the catalog.
var parsers = map[string]func([]byte) ([]Prefix, error){
	"aws":              parseAWS,
	"gcp":              parseGCP,
	"azure":            parseAzure,
	"oracle":           parseOracle,
	"fastly":           parseFastly,
	"github":           parseGitHub,
	"digitalocean_csv": parseDigitalOceanCSV,
	"text":             parseText,
}

func parseAWS(data []byte) ([]Prefix, error) {
	var f struct {
		Prefixes []struct {
			IPPrefix string `json:"ip_prefix"`
			Region   string `json:"region"`
			Service  string `json:"service"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Region     string `json:"region"`
			Service    string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}

	var out []Prefix
	for _, p := range f.Prefixes {
		add(&out, p.IPPrefix, p.Region, p.Service)
	}
	for _, p := range f.IPv6Prefixes {
		add(&out, p.IPv6Prefix, p.Region, p.Service)
	}
	return out, nil
}

func parseGCP(data []byte) ([]Prefix, error) {
	var f struct {
		Prefixes []struct {
			IPv4Prefix string `json:"ipv4Prefix"`
			IPv6Prefix string `json:"ipv6Prefix"`
			Scope      string `json:"scope"`
			Service    string `json:"service"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}

	var out []Prefix
	for _, p := range f.Prefixes {
		cidr := p.IPv4Prefix
		if cidr == "" {
			cidr = p.IPv6Prefix
		}
		add(&out, cidr, p.Scope, p.Service)
	}
	return out, nil
}

func parseAzure(data []byte) ([]Prefix, error) {
	var f struct {
		Values []struct {
			Properties struct {
				Region          string   `json:"region"`
				SystemService   string   `json:"systemService"`
				AddressPrefixes []string `json:"addressPrefixes"`
			} `json:"properties"`
		} `json:"values"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}

	var out []Prefix
	for _, v := range f.Values {
		for _, cidr := range v.Properties.AddressPrefixes {
			add(&out, cidr, v.Properties.Region, v.Properties.SystemService)
		}
	}
	return out, nil
}

func parseOracle(data []byte) ([]Prefix, error) {
	var f struct {
		Regions []struct {
			Region string `json:"region"`
			CIDRs  []struct {
				CIDR string   `json:"cidr"`
				Tags []string `json:"tags"`
			} `json:"cidrs"`
		} `json:"regions"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}

	var out []Prefix
	for _, r := range f.Regions {
		for _, c := range r.CIDRs {
			add(&out, c.CIDR, r.Region, strings.Join(c.Tags, ","))
		}
	}
	return out, nil
}

func parseFastly(data []byte) ([]Prefix, error) {
	var f struct {
		Addresses     []string `json:"addresses"`
		IPv6Addresses []string `json:"ipv6_addresses"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}

	var out []Prefix
	for _, cidr := range f.Addresses {
		add(&out, cidr, "", "")
	}
	for _, cidr := range f.IPv6Addresses {
		add(&out, cidr, "", "")
	}
	return out, nil
}

// parseGitHub reads GitHub's /meta document, whose service keys (hooks, web,
// api, git, pages, actions and the like) each hold a list of CIDRs. Keys
// that are not a list of CIDRs (booleans, fingerprints, domains) are skipped.
func parseGitHub(data []byte) ([]Prefix, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	var out []Prefix
	for service, msg := range raw {
		var cidrs []string
		if json.Unmarshal(msg, &cidrs) != nil {
			continue
		}
		for _, cidr := range cidrs {
			add(&out, cidr, "", service)
		}
	}
	return out, nil
}

// parseDigitalOceanCSV reads DigitalOcean's geofeed CSV: prefix, country,
// region (ISO subdivision), city, postal code. Only the prefix and region
// are kept.
func parseDigitalOceanCSV(data []byte) ([]Prefix, error) {
	var out []Prefix
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ",")
		region := ""
		if len(fields) >= 3 {
			region = strings.TrimSpace(fields[2])
		}
		add(&out, strings.TrimSpace(fields[0]), region, "")
	}
	return out, sc.Err()
}

// parseText reads a plain list of one CIDR per line, skipping blanks and
// comments.
func parseText(data []byte) ([]Prefix, error) {
	var out []Prefix
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		add(&out, line, "", "")
	}
	return out, sc.Err()
}

// add appends an attributed prefix, accepting either a CIDR or a bare address
// (taken as a host route). An unparseable entry is skipped: a provider feed
// carries far more than Amass needs, and one malformed line should not fail
// the whole feed.
func add(out *[]Prefix, cidr, region, service string) {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return
	}
	if p, err := netip.ParsePrefix(cidr); err == nil {
		*out = append(*out, Prefix{Prefix: p, Region: region, Service: service})
		return
	}
	if a, err := netip.ParseAddr(cidr); err == nil {
		*out = append(*out, Prefix{Prefix: netip.PrefixFrom(a, a.BitLen()), Region: region, Service: service})
	}
}

// strictDecode decodes JSON rejecting unknown fields and trailing content, so
// a typo in the catalog is a build-time panic rather than a silent default.
func strictDecode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON")
	}
	return nil
}
