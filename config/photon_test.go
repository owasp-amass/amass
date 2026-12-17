// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestPhotonURL(t *testing.T) {
	var none *Config
	if none.PhotonURL() != "" || (&Config{}).PhotonURL() != "" {
		t.Error("no setting names a server")
	}
	for value, want := range map[any]string{
		"https://photon.acme.example/": "https://photon.acme.example",
		" http://192.0.2.10:2322 ":     "http://192.0.2.10:2322",
		"photon.acme.example":          "",
		"ftp://photon.acme.example":    "",
		"":                             "",
		42:                             "",
	} {
		c := &Config{Options: map[string]any{PhotonURLOption: value}}
		if got := c.PhotonURL(); got != want {
			t.Errorf("%v: %q, want %q", value, got, want)
		}
	}
}
