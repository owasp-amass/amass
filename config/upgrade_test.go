// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A configuration written for Amass v5 is refused with everything to change
// in it, not one setting a run.
func TestV5SettingsAreNamedTogether(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("options:\n  datasources: ./datasources.yaml\n  rigid_boundaries: true\n"+
		"  default_transform_values:\n    ttl: 60\ntransformations:\n  Location->ALL:\n    ttl: 60\n"), 0600); err != nil {
		t.Fatal(err)
	}

	err := NewConfig().LoadSettings(path)
	if err == nil {
		t.Fatal("a v5 configuration was accepted")
	}
	for _, want := range []string{path, "amass secrets set", "transformations.default", "policy-strict.yaml",
		"StreetAddress->ALL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message lacks %q:\n%v", want, err)
		}
	}
}

// A command runs without a configuration, and not with one that is there and
// does not load, wherever it was found.
func TestAcquireIfPresent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(cfgEnvironVar, "")
	_ = os.Unsetenv(cfgEnvironVar)
	if _, err := os.Stat(filepath.Join(systemCfgDir, outputDirName, defaultCfgFile)); err == nil {
		t.Skip("this machine has a system configuration")
	}

	if err := AcquireIfPresent(dir, "", NewConfig()); err != nil {
		t.Errorf("no configuration: %v", err)
	}
	if err := AcquireConfig(dir, "", NewConfig()); !errors.Is(err, ErrNoConfig) {
		t.Errorf("AcquireConfig without one = %v", err)
	}
	if err := AcquireIfPresent(dir, filepath.Join(dir, "named.yaml"), NewConfig()); err == nil {
		t.Error("a named file that is missing was no error")
	}

	if err := os.WriteFile(filepath.Join(dir, defaultCfgFile), []byte("options:\n  datasources: x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := AcquireIfPresent(dir, "", NewConfig()); err == nil {
		t.Error("the directory's file does not load, and the command would run on half of it")
	}
}
