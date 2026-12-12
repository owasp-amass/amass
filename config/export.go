// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"
)

// ExportOption is the options object describing the systems amass export
// sends records to: options.export {<system>: {<setting>: <value>}}, such
// as {splunk: {url: "https://splunk.example:8088", index: security}}. It
// holds where each system is, never its token or key: those are kept in
// the encrypted store or given in the environment.
const ExportOption = "export"

// secretSettings are setting names that would hold a secret, which
// options.export refuses so that none is written into a file.
var secretSettings = []string{"apikey", "api_key", "key", "token", "secret", "client_secret", "password"}

// ExportSettings returns options.export.<system>, or nil when the
// configuration does not describe the system.
func (c *Config) ExportSettings(system string) map[string]string {
	if c == nil || c.Options == nil {
		return nil
	}
	raw, _ := c.Options[ExportOption].(map[string]interface{})
	m, ok := raw[system].(map[string]interface{})
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = strings.TrimSpace(s)
		}
	}
	return out
}

// loadExportSettings checks options.export: systems by name, each with
// settings that are text, none of them a secret.
func (c *Config) loadExportSettings(_ *Config) error {
	raw, ok := c.Options[ExportOption]
	if !ok {
		return nil
	}
	systems, ok := raw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("%s must be an object of systems, such as {splunk: {url: ...}}", ExportOption)
	}
	for system, v := range systems {
		settings, ok := v.(map[string]interface{})
		if !ok {
			return fmt.Errorf("%s.%s must be an object of settings, such as {url: ...}", ExportOption, system)
		}
		for name, value := range settings {
			if _, ok := value.(string); !ok {
				return fmt.Errorf("%s.%s.%s must be text (put a value such as an ID in quotes)",
					ExportOption, system, name)
			}
			for _, secret := range secretSettings {
				if strings.EqualFold(name, secret) {
					return fmt.Errorf("%s.%s.%s: a token or key does not belong in the configuration; "+
						"store it with amass secrets set -set export", ExportOption, system, name)
				}
			}
		}
	}
	return nil
}
