// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package fofa reverse-searches FOFA for the origin hosts that serve a
// fingerprint the organization already has. On an in-scope favicon_mmh3 or JARM
// Identifier it asks FOFA which hosts serve the same value and records each hit
// as an IPAddress enqueued for probing (reverse-search-collectors-spec.md). It also asks FOFA
// for the host names below each domain in scope.
package fofa

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/reversesearch"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
)

// searchURL is the FOFA search endpoint.
const searchURL = "https://fofa.info/api/v1/search/all"

// Source is the FOFA reverse search: an account email (the username) and an
// API key in the query string, with the query base-64 encoded.
var Source = support.OriginSource{
	Name:        "FOFA",
	Query:       reversesearch.FofaQueryBase64,
	Request:     request,
	Credentials: []string{"username", "apikey"},
	Parse:       reversesearch.ParseFofa,
	Names: &support.NameSource{
		Name:    "FOFA",
		Every:   time.Second,
		Pages:   10,
		Request: nameRequest,
		Parse:   parseNames,
	},
}

// namePageSize is how many hosts one page of a domain's names holds.
const namePageSize = 500

// NewFOFA returns the FOFA plugin.
func NewFOFA() et.Plugin { return support.NewOriginSearch(Source) }

func request(qb64 string, cred *config.Credentials) *amasshttp.Request {
	if cred.Username == "" || cred.Apikey == "" {
		return nil
	}
	return search(qb64, cred, "ip,port", 100, 1)
}

func search(qb64 string, cred *config.Credentials, fields string, size, page int) *amasshttp.Request {
	return &amasshttp.Request{URL: searchURL + "?fields=" + fields + "&size=" + strconv.Itoa(size) +
		"&page=" + strconv.Itoa(page) + "&email=" + url.QueryEscape(cred.Username) +
		"&key=" + url.QueryEscape(cred.Apikey) + "&qbase64=" + url.QueryEscape(qb64)}
}

func nameRequest(domain string, cred *config.Credentials, page int) *amasshttp.Request {
	if cred.Username == "" || cred.Apikey == "" {
		return nil
	}
	query := base64.StdEncoding.EncodeToString([]byte(`domain="` + domain + `"`))
	return search(query, cred, "host", namePageSize, page)
}

// parseNames reads the hosts of a page of results. FOFA answers a request
// it refuses with status 200 and the reason.
func parseNames(_, body string) ([]string, bool, error) {
	var answer struct {
		Error   bool     `json:"error"`
		Message string   `json:"errmsg"`
		Results []string `json:"results"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return nil, false, err
	}
	if answer.Error {
		return nil, false, errors.New("FOFA refused the request: " + answer.Message)
	}
	return answer.Results, len(answer.Results) == namePageSize, nil
}
