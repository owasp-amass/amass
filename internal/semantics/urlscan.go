// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

//go:embed urlscan.json
var urlscanJSON []byte

// urlscanDomain is where a domain goes in the catalog's query.
const urlscanDomain = "{domain}"

// URLScan is how urlscan.io's Search API is read. Loaded from urlscan.json;
// see that file's _about.
type URLScan struct {
	License         string   `json:"_license"`
	About           string   `json:"_about"`
	SearchAPI       string   `json:"search_api"`
	Query           string   `json:"query"`
	PageSize        int      `json:"page_size"`
	MaxPages        int      `json:"max_pages"`
	RequestSeconds  int      `json:"request_seconds"`
	MaxQuietSeconds int      `json:"max_quiet_seconds"`
	Sources         []string `json:"sources"`
}

var loadURLScan = sync.OnceValue(func() URLScan {
	var c URLScan
	dec := json.NewDecoder(bytes.NewReader(urlscanJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		panic("urlscan.json: " + err.Error())
	}
	if !strings.HasPrefix(c.SearchAPI, "https://") || !strings.Contains(c.Query, urlscanDomain) ||
		c.PageSize <= 0 || c.MaxPages <= 0 || c.RequestSeconds <= 0 || c.MaxQuietSeconds <= 0 || len(c.Sources) == 0 {
		panic("urlscan.json: search_api (https), query (with " + urlscanDomain + "), page_size, max_pages, " +
			"request_seconds, max_quiet_seconds and sources are required")
	}
	return c
})

// URLScanCatalog returns how urlscan.io is read.
func URLScanCatalog() URLScan { return loadURLScan() }

// SearchURL returns the request for the scans of a domain: the first page,
// or with after, the sort value of the last scan read, the page that
// follows it.
func (c URLScan) SearchURL(domain, after string) string {
	q := url.Values{"q": {strings.ReplaceAll(c.Query, urlscanDomain, domain)}, "size": {strconv.Itoa(c.PageSize)}}
	if after != "" {
		q.Set("search_after", after)
	}
	return c.SearchAPI + "?" + q.Encode()
}
