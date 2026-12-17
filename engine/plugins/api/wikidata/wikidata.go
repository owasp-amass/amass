// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package wikidata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	"github.com/owasp-amass/amass/v5/internal/afmt"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
)

// endpoint is the Wikidata Query Service SPARQL endpoint.
const endpoint = "https://query.wikidata.org/sparql"

// agent is the User-Agent of the requests to Wikimedia's services. Their
// User-Agent policy asks a script to name itself and give a way to reach
// its authors, and limits a client that does not (or that sends a browser's
// name) to very few requests: every query was answered 429.
var agent = amasshttp.Header{"User-Agent": {"OWASP-Amass/" + strings.TrimPrefix(afmt.Version, "v") +
	" (https://github.com/owasp-amass/amass)"}}

// company is one organization Wikidata identifies as the entity whose official
// website (P856) is the queried domain.
type company struct {
	QID string // Wikidata entity id, e.g. Q1396863
	// Name is the English label (rdfs:label), LegalName the official name
	// (P1448), Country the ISO 3166-1 alpha-2 of P17 (via P297), LEI P1278 and
	// Website the matched official website (P856).
	org.DomainIdentity
	// HQ is where its headquarters are (P159).
	HQ headquarters
}

// sparqlResponse is the Wikidata SPARQL JSON result envelope. Each binding maps
// a variable name to a typed value.
type sparqlResponse struct {
	Results struct {
		Bindings []map[string]struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"bindings"`
	} `json:"results"`
}

// websiteValues builds the SPARQL VALUES list of canonical official-website
// URLs for a domain: both schemes, with and without a trailing slash, for the
// bare host and its www. host, each as an IRI and as a string literal (the url
// datatype is an IRI in Wikidata's RDF, but the literal forms cost nothing and
// guard against representation differences). Matching exact values lets the
// query use Wikidata's P856 index instead of scanning every website statement
// (which times out and loads their service — principle 16).
func websiteValues(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	var urls []string
	for _, h := range []string{d, "www." + d} {
		for _, scheme := range []string{"https://", "http://"} {
			for _, tail := range []string{"/", ""} {
				urls = append(urls, scheme+h+tail)
			}
		}
	}
	var vals []string
	for _, u := range urls {
		vals = append(vals, "<"+u+">", `"`+u+`"`)
	}
	return strings.Join(vals, " ")
}

// buildQuery returns the SPARQL that reverse-looks-up a domain to the entity
// whose official website it is, with that entity's official name, country
// (as an ISO alpha-2 code), LEI and headquarters (P159: its coordinates and
// their precision, street address and city). It matches exact website values through
// VALUES so the P856 index is used rather than a full scan.
func buildQuery(domain string) string {
	return `SELECT ?item ?itemLabel ?legal ?iso ?lei ?website ?hqlat ?hqlon ?hqprec ?hqstreet ?hqcityLabel WHERE {
  VALUES ?website { ` + websiteValues(domain) + ` }
  ?item wdt:P856 ?website .
  OPTIONAL { ?item wdt:P1448 ?legal. }
  OPTIONAL { ?item wdt:P17 ?country. ?country wdt:P297 ?iso. }
  OPTIONAL { ?item wdt:P1278 ?lei. }` + hqQuery + `
  SERVICE wikibase:label { bd:serviceParam wikibase:language "en". }
} LIMIT 50`
}

// qidFromURI returns the Qxxxx id from a Wikidata entity URI.
func qidFromURI(uri string) string {
	if i := strings.LastIndexByte(uri, '/'); i >= 0 {
		return uri[i+1:]
	}
	return uri
}

// queryByDomain asks Wikidata which entity's official website is the domain.
// It returns every distinct entity matched; a caller treats more than one as
// ambiguous and resolves none (principle 8: never guess between candidates).
func queryByDomain(ctx context.Context, client *http.Client, rl interface {
	Wait(context.Context) error
}, domain string) ([]company, error) {
	u := endpoint + "?format=json&query=" + url.QueryEscape(buildQuery(domain))

	_ = rl.Wait(ctx)
	wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	resp, err := amasshttp.RequestWebPage(wctx, client, &amasshttp.Request{URL: u, Header: agent})
	switch {
	case err != nil:
		return nil, err
	case resp == nil:
		return nil, errors.New("no answer")
	// a refusal (429) or an outage answers with a page, not results
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	case resp.Body == "":
		return nil, errors.New("empty answer")
	}
	return parseSPARQL([]byte(resp.Body))
}

// parseSPARQL reads a Wikidata SPARQL JSON response into the distinct entities
// it names, keyed by QID (a company can have several website/LEI rows).
func parseSPARQL(body []byte) ([]company, error) {
	var r sparqlResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}

	byQID := map[string]*company{}
	var order []string
	for _, b := range r.Results.Bindings {
		item, ok := b["item"]
		if !ok || item.Value == "" {
			continue
		}
		qid := qidFromURI(item.Value)
		c := byQID[qid]
		if c == nil {
			c = &company{QID: qid}
			byQID[qid] = c
			order = append(order, qid)
		}
		if v := b["itemLabel"].Value; v != "" && c.Name == "" {
			c.Name = v
		}
		if v := b["legal"].Value; v != "" && c.LegalName == "" {
			c.LegalName = v
		}
		if v := b["iso"].Value; v != "" && c.Country == "" {
			c.Country = strings.ToUpper(strings.TrimSpace(v))
		}
		if v := b["lei"].Value; v != "" && c.LEI == "" {
			c.LEI = strings.ToUpper(strings.TrimSpace(v))
		}
		if v := b["website"].Value; v != "" && c.Website == "" {
			c.Website = v
		}
		row := map[string]string{}
		for _, k := range []string{"hqlat", "hqlon", "hqprec", "hqstreet", "hqcityLabel"} {
			row[k] = b[k].Value
		}
		c.HQ.read(row)
	}

	out := make([]company, 0, len(order))
	for _, qid := range order {
		// An unlabeled QID (label equals the id) carries no usable name.
		c := byQID[qid]
		if c.Name == "" || strings.EqualFold(c.Name, qid) {
			continue
		}
		out = append(out, *c)
	}
	return out, nil
}
