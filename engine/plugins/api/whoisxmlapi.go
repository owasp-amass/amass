// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/url"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
)

// NewWhoisXMLAPI returns the plugin that asks WhoisXML API's Subdomains
// Lookup for the names below a domain.
func NewWhoisXMLAPI() et.Plugin {
	return support.NewNameSearch(support.NameSource{
		Name:        "WhoisXMLAPI",
		Every:       500 * time.Millisecond,
		Credentials: []string{"apikey"},
		Request: func(domain string, cred *config.Credentials, _ int) *amasshttp.Request {
			if cred.Apikey == "" {
				return nil
			}
			return &amasshttp.Request{URL: "https://subdomains.whoisxmlapi.com/api/v1?apiKey=" +
				url.QueryEscape(cred.Apikey) + "&domainName=" + url.QueryEscape(domain)}
		},
		Parse: parseWhoisXML,
	})
}

func parseWhoisXML(_, body string) ([]string, bool, error) {
	var answer struct {
		Result struct {
			Records []struct {
				Domain string `json:"domain"`
			} `json:"records"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return nil, false, err
	}

	names := make([]string, 0, len(answer.Result.Records))
	for _, r := range answer.Result.Records {
		names = append(names, r.Domain)
	}
	return names, false, nil
}
