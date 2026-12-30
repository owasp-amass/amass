// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/url"
	"time"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
)

// NewAlienVault returns the plugin that asks AlienVault's Open Threat
// Exchange for the names its passive DNS has seen below a domain. A request
// without a key is refused (403); a free account gives one.
func NewAlienVault() et.Plugin {
	return support.NewNameSearch(support.NameSource{
		Name:        "AlienVault",
		Every:       2 * time.Second,
		Credentials: []string{"apikey"},
		Request: func(domain string, cred *config.Credentials, _ int) *amasshttp.Request {
			if cred.Apikey == "" {
				return nil
			}
			return &amasshttp.Request{
				URL: "https://otx.alienvault.com/api/v1/indicators/domain/" + url.PathEscape(domain) +
					"/passive_dns",
				Header: amasshttp.Header{"X-OTX-API-KEY": []string{cred.Apikey}},
			}
		},
		Parse: parseAlienVault,
	})
}

func parseAlienVault(_, body string) ([]string, bool, error) {
	var answer struct {
		Records []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return nil, false, err
	}

	names := make([]string, 0, len(answer.Records))
	for _, r := range answer.Records {
		names = append(names, r.Hostname)
	}
	return names, false, nil
}
