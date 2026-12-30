// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package shodan reverse-searches Shodan for the origin hosts that serve a
// fingerprint the organization already has. On a fingerprint Identifier
// (favicon_mmh3 or JARM) carried by an in-scope host, it asks Shodan which IPs
// serve the same value — candidate origins behind a CDN/WAF — and records each
// as an IPAddress with Shodan provenance, then enqueues it for Amass's own
// service discovery to probe (ai-design-principles.md, principle 10;
// reverse-search-collectors-spec.md). It also asks Shodan for the host names
// below each domain in scope, and in active runs for the open ports of the
// addresses the probes are about to reach.
package shodan

import (
	"encoding/json"
	"net/url"
	"strconv"
	"time"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	"github.com/owasp-amass/amass/v6/engine/plugins/support/reversesearch"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
)

// searchURL is the Shodan host search endpoint.
const searchURL = "https://api.shodan.io/shodan/host/search"

// Source is the Shodan reverse search: an API key in the query string.
var Source = support.OriginSource{
	Name:        "Shodan",
	Query:       reversesearch.ShodanQuery,
	Request:     request,
	Credentials: []string{"apikey"},
	Parse:       reversesearch.ParseShodan,
	Names: &support.NameSource{
		Name:    "Shodan",
		Every:   time.Second,
		Pages:   maxNamePages,
		Request: nameRequest,
		Parse:   parseNames,
	},
	Ports: &support.PortSource{
		Every:   time.Second,
		Request: portRequest,
		Parse:   parsePorts,
	},
}

// hostURL is the Shodan endpoint for what it knows of an address.
const hostURL = "https://api.shodan.io/shodan/host/"

// domainURL is the Shodan endpoint for the DNS records of a domain.
const domainURL = "https://api.shodan.io/dns/domain/"

// maxNamePages bounds the pages asked for of one domain: each takes a query
// credit of the account.
const maxNamePages = 5

// NewShodan returns the Shodan plugin.
func NewShodan() et.Plugin { return support.NewOriginSearch(Source) }

func request(query string, cred *config.Credentials) *amasshttp.Request {
	if cred.Apikey == "" {
		return nil
	}
	return &amasshttp.Request{URL: searchURL + "?key=" + url.QueryEscape(cred.Apikey) +
		"&query=" + url.QueryEscape(query)}
}

func nameRequest(domain string, cred *config.Credentials, page int) *amasshttp.Request {
	if cred.Apikey == "" {
		return nil
	}
	return &amasshttp.Request{URL: domainURL + url.PathEscape(domain) + "?key=" + url.QueryEscape(cred.Apikey) +
		"&page=" + strconv.Itoa(page)}
}

// parseNames reads the labels Shodan lists below the domain.
func parseNames(domain, body string) ([]string, bool, error) {
	var answer struct {
		Subdomains []string `json:"subdomains"`
		More       bool     `json:"more"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return nil, false, err
	}

	names := make([]string, 0, len(answer.Subdomains))
	for _, label := range answer.Subdomains {
		names = append(names, label+"."+domain)
	}
	return names, answer.More, nil
}

func portRequest(addr string, cred *config.Credentials) *amasshttp.Request {
	if cred.Apikey == "" {
		return nil
	}
	// minify leaves out the banners
	return &amasshttp.Request{URL: hostURL + url.PathEscape(addr) + "?key=" + url.QueryEscape(cred.Apikey) + "&minify=true"}
}

func parsePorts(body string) ([]int, error) {
	var answer struct {
		Ports []int `json:"ports"`
	}
	err := json.Unmarshal([]byte(body), &answer)
	return answer.Ports, err
}
