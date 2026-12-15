// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestNominatimURL(t *testing.T) {
	var none *Config
	if none.NominatimURL() != DefaultNominatimURL || (&Config{}).NominatimURL() != DefaultNominatimURL {
		t.Error("no setting is not the default server")
	}
	for value, want := range map[any]string{
		"https://geocode.acme.example/": "https://geocode.acme.example",
		" http://10.0.0.5:8080 ":        "http://10.0.0.5:8080",
		"geocode.acme.example":          DefaultNominatimURL,
		"ftp://geocode.acme.example":    DefaultNominatimURL,
		"":                              DefaultNominatimURL,
		42:                              DefaultNominatimURL,
	} {
		c := &Config{Options: map[string]any{NominatimURLOption: value}}
		if got := c.NominatimURL(); got != want {
			t.Errorf("%v: %q, want %q", value, got, want)
		}
	}
}
