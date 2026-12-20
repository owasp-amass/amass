// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

//go:embed app_store.json
var appStoreJSON []byte

// AppStore is how Apple's App Store is read for the apps a domain declares.
// Loaded from app_store.json; see that file's _about.
type AppStore struct {
	License        string   `json:"_license"`
	About          string   `json:"_about"`
	LookupAPI      string   `json:"lookup_api"`
	Countries      []string `json:"countries"`
	RequestSeconds int      `json:"request_seconds"`
	ProductType    string   `json:"product_type"`
	Sources        []string `json:"sources"`
}

var storefront = regexp.MustCompile(`^[a-z]{2}$`)

var loadAppStore = sync.OnceValue(func() AppStore {
	var c AppStore
	dec := json.NewDecoder(bytes.NewReader(appStoreJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		panic("app_store.json: " + err.Error())
	}
	ok := strings.HasPrefix(c.LookupAPI, "https://") && len(c.Countries) > 0 && c.RequestSeconds > 0 &&
		c.ProductType != "" && len(c.Sources) > 0
	for _, cc := range c.Countries {
		ok = ok && storefront.MatchString(cc)
	}
	if !ok {
		panic("app_store.json: lookup_api (https), countries (two lower-case letters each), request_seconds, " +
			"product_type and sources are required")
	}
	return c
})

// AppStoreCatalog returns how Apple's App Store is read.
func AppStoreCatalog() AppStore { return loadAppStore() }

// LookupURL returns the request for an app by its bundle ID in a storefront.
func (c AppStore) LookupURL(bundleID, country string) string {
	return c.LookupAPI + "?" + url.Values{"bundleId": {bundleID}, "country": {country}}.Encode()
}
