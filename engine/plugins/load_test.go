// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package plugins

import (
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/registry"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// TestLoadAndStartPlugins ensures every registered plugin starts and registers
// its handlers without conflict. Registering two exclusive handlers at the same
// position for one EventType fails, which aborts startup and leaves the engine
// unhealthy, so this guards against that regression.
func TestLoadAndStartPlugins(t *testing.T) {
	r := registry.NewRegistry(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := LoadAndStartPlugins(r); err != nil {
		t.Fatalf("plugins failed to load and register cleanly: %v", err)
	}
}

// The keyed data sources declare the credential fields they read, so the
// tools can ask for exactly those.
func TestKeyedSources(t *testing.T) {
	keyed := KeyedSources()
	for name, want := range map[string]string{"Shodan": "apikey", "Censys": "secret", "SecurityTrails": "apikey",
		"HaveIBeenPwned": "apikey", "Companies-House": "apikey",
		"FlightAware": "apikey"} {
		found := false
		for _, f := range keyed[name] {
			found = found || f == want
		}
		if !found {
			t.Errorf("%s declares %v, want %s among them", name, keyed[name], want)
		}
	}
	for _, keyless := range []string{"XposedOrNot", "Keybase", "crt.sh", "IRS-EO-BMF", "FAA-Aircraft-Registry"} {
		if _, ok := keyed[keyless]; ok {
			t.Errorf("the keyless %s declares credentials", keyless)
		}
	}
}

// other_plugins.json names plugins, and none that needs credentials for an
// outside service, which are data sources; the CROWler's are those of a server
// of the user's.
func TestOtherPluginsAreNotDataSources(t *testing.T) {
	var f struct {
		Plugins map[string]string `json:"plugins"`
	}
	if err := json.Unmarshal(semantics.File("other_plugins.json"), &f); err != nil {
		t.Fatal(err)
	}
	names, keyed := PluginNames(), KeyedSources()
	for name, does := range f.Plugins {
		if !slices.Contains(names, name) || does == "" || semantics.IsDataSource(name) {
			t.Errorf("%s: %q is no plugin, or says nothing of what it does", name, does)
		}
		if _, ok := keyed[name]; ok && name != "CROWler" {
			t.Errorf("%s needs credentials, so it is a data source", name)
		}
	}
	for _, name := range []string{"crt.sh", "Documents", "RDAP", "Wayback", "Shodan"} {
		if !semantics.IsDataSource(name) {
			t.Errorf("%s asks an outside service, and is not taken for a data source", name)
		}
	}
}
