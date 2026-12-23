// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// ErrNoConfig says that no configuration file was named and none is in the
// places one is looked for.
var ErrNoConfig = errors.New("no configuration file was found")

// AcquireIfPresent loads the configuration as AcquireConfig does, for a
// command that can run without one: that there is none is no error. A file
// that is there and does not load is one, whether it was named or found, so
// nothing runs on half of it.
func AcquireIfPresent(dir, file string, cfg *Config) error {
	if err := AcquireConfig(dir, file, cfg); err != nil && !errors.Is(err, ErrNoConfig) {
		return err
	}
	return nil
}

// refuseV5Settings stops a configuration written for Amass v5, naming at
// once everything to change, so none of its settings is lost silently.
func refuseV5Settings(path string, data []byte) error {
	var doc struct {
		Options         map[string]any `yaml:"options"`
		Transformations map[string]any `yaml:"transformations"`
	}
	if yaml.Unmarshal(data, &doc) != nil {
		return nil // loading says what is wrong with it
	}

	var fixes []string
	if _, ok := doc.Options["datasources"]; ok {
		fixes = append(fixes, "options.datasources: remove it. Keys are no longer kept in a file: store each one with "+
			"\"amass secrets set <source> apikey\"")
	}
	if _, ok := doc.Options["default_transform_values"]; ok {
		fixes = append(fixes, "options.default_transform_values: moved to transformations.default")
	}
	if _, ok := doc.Options["rigid_boundaries"]; ok {
		fixes = append(fixes, "options.rigid_boundaries: removed. The expansion policy policy-strict.yaml holds a "+
			"run to its given scope")
	}
	for key := range doc.Transformations {
		if from, to, ok := strings.Cut(key, "->"); ok && strings.EqualFold(strings.TrimSpace(from), "Location") {
			fixes = append(fixes, fmt.Sprintf("transformations: %s is now StreetAddress->%s", key, to))
			break
		}
	}
	if len(fixes) == 0 {
		return nil
	}

	return fmt.Errorf("%s was written for an earlier Amass. Change these settings, or move the file away and "+
		"Amass writes a new one:\n  - %s", path, strings.Join(fixes, "\n  - "))
}
