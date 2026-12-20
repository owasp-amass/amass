// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ExportOption is the options object describing the systems amass export
// sends records to: options.export {<system>: {<setting>: <value>}}, such
// as {splunk: {url: "https://splunk.example:8088", index: security}}. It
// holds where each system is, never its token or key: those are kept in
// the encrypted store or given in the environment.
const ExportOption = "export"

// exportScope is the one setting of options.export that is not a system:
// the path of the engagement's scope file, which says what the exports
// that aim other tools at a subject may write (amass export targets).
const exportScope = "scope"

// exportRun is the other: what amass export run delivers, each export
// with the systems it goes to, such as {alerts: [slack, soar], findings:
// splunk}.
const exportRun = "run"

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

// ExportScope returns the path of the scope file options.export.scope
// names, or "" when it names none. A path that is not absolute is beside
// the configuration file.
func (c *Config) ExportScope() string {
	if c == nil || c.Options == nil {
		return ""
	}
	raw, _ := c.Options[ExportOption].(map[string]interface{})
	path, _ := raw[exportScope].(string)
	if path = strings.TrimSpace(path); path == "" || filepath.IsAbs(path) || c.Filepath == "" {
		return path
	}
	return filepath.Join(filepath.Dir(c.Filepath), path)
}

// ExportRun returns options.export.run: each export amass export run
// delivers, with the systems it goes to, in lower case and each once. It
// is empty when the configuration names none.
func (c *Config) ExportRun() (map[string][]string, error) {
	if c == nil || c.Options == nil {
		return map[string][]string{}, nil
	}
	raw, _ := c.Options[ExportOption].(map[string]interface{})
	v, ok := raw[exportRun]
	if !ok {
		return map[string][]string{}, nil
	}
	return exportRunOf(v)
}

// exportRunOf reads options.export.run: an object of exports, each with a
// system or a list of them (a system may also be several separated by
// commas).
func exportRunOf(v interface{}) (map[string][]string, error) {
	runs, ok := v.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("%s.%s must be an object of exports and where each goes, such as "+
			"{alerts: [slack], findings: [splunk]}", ExportOption, exportRun)
	}
	out := make(map[string][]string, len(runs))
	for name, to := range runs {
		var given []string
		switch t := to.(type) {
		case string:
			given = strings.Split(t, ",")
		case []interface{}:
			for _, x := range t {
				s, ok := x.(string)
				if !ok {
					return nil, fmt.Errorf("%s.%s.%s must list systems by name, such as [slack, soar]",
						ExportOption, exportRun, name)
				}
				given = append(given, strings.Split(s, ",")...)
			}
		default:
			return nil, fmt.Errorf("%s.%s.%s must be a system or a list of systems, such as [slack, soar]",
				ExportOption, exportRun, name)
		}
		seen := map[string]bool{}
		var systems []string
		for _, s := range given {
			s = strings.ToLower(strings.TrimSpace(s))
			if s != "" && !seen[s] {
				seen[s] = true
				systems = append(systems, s)
			}
		}
		if len(systems) == 0 {
			return nil, fmt.Errorf("%s.%s.%s names no system", ExportOption, exportRun, name)
		}
		out[strings.ToLower(strings.TrimSpace(name))] = systems
	}
	return out, nil
}

// ExportScopeOf returns the path of the scope file the configuration
// file names (options.export.scope), or "" when it names none, reading
// only that setting: a server that runs for days asks again for every
// answer, so that a scope changed since it started is the one that
// holds.
func ExportScopeOf(file string) (string, error) {
	c, err := optionsOf(file)
	if err != nil {
		return "", err
	}
	if err := c.loadExportSettings(c); err != nil {
		return "", err
	}
	return c.ExportScope(), nil
}

// optionsOf reads the options of a configuration file and nothing else of
// it, for a server that asks for one setting again while it runs.
func optionsOf(file string) (*Config, error) {
	path, err := filepath.Abs(file)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Options map[string]interface{} `yaml:"options"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &Config{Options: doc.Options, Filepath: path}, nil
}

// loadExportSettings checks options.export: systems by name, each with
// settings that are text, none of them a secret, and the scope file's
// path.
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
		if system == exportScope {
			if _, ok := v.(string); !ok {
				return fmt.Errorf("%s.%s must be the path of a scope file", ExportOption, system)
			}
			continue
		}
		if system == exportRun {
			if _, err := exportRunOf(v); err != nil {
				return err
			}
			continue
		}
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
