// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed privacy_services.json
var privacyServicesJSON []byte

// PrivacyServices is the catalog that tells a registration privacy service
// or a redaction from a real registrant. Loaded from privacy_services.json;
// see that file's _about. The registrant package compares values with it.
type PrivacyServices struct {
	License    string   `json:"_license"`
	About      string   `json:"_about"`
	Redactions []string `json:"redactions"`
	Services   []string `json:"services"`
	Pair       struct {
		First  []string `json:"first"`
		Second []string `json:"second"`
	} `json:"pair"`
	Exceptions []string `json:"exceptions"`
}

var loadPrivacyServices = sync.OnceValue(func() PrivacyServices {
	var p PrivacyServices
	dec := json.NewDecoder(bytes.NewReader(privacyServicesJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		panic("privacy_services.json: " + err.Error())
	}

	// every list but exceptions is needed, and no list repeats a value
	for _, l := range []struct {
		name     string
		values   []string
		required bool
	}{
		{"redactions", p.Redactions, true},
		{"services", p.Services, true},
		{"pair.first", p.Pair.First, true},
		{"pair.second", p.Pair.Second, true},
		{"exceptions", p.Exceptions, false},
	} {
		if l.required && len(l.values) == 0 {
			panic("privacy_services.json: " + l.name + " is empty")
		}
		seen := map[string]bool{}
		for _, v := range l.values {
			n := strings.ToLower(strings.Join(strings.Fields(v), " "))
			if n == "" || n != v || seen[n] {
				panic("privacy_services.json: " + l.name + " holds an empty, repeated or unnormalized value: " + v)
			}
			seen[n] = true
		}
	}

	return p
})

// PrivacyServicesCatalog returns the privacy service catalog.
func PrivacyServicesCatalog() PrivacyServices { return loadPrivacyServices() }
