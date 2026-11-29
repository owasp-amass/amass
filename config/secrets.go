// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"
)

// SecretsOption is the options object naming the credential sets a session
// uses: options.secrets {set, fallback, sources}. A credential set is a
// named group of data source credentials in the Asset Database's encrypted
// store (amass secrets set -set <name>), such as one client's keys.
const SecretsOption = "secrets"

// DefaultCredentialSet is the set credentials are stored in when none is
// named, and the default fallback.
const DefaultCredentialSet = "shared"

// NoFallback, as options.secrets.fallback, keeps a session to the sets it
// names: neither the shared set nor the environment fills what they lack.
const NoFallback = "none"

// CredentialSets are the credential sets a session takes each data source's
// credentials from (options.secrets).
type CredentialSets struct {
	// Set is the set every data source's credentials come from first;
	// empty when none is named.
	Set string
	// Fallback is the set used when Set and the environment have none:
	// DefaultCredentialSet unless the configuration names another, or
	// NoFallback.
	Fallback string
	// Sources name a set for single data sources, by name, ahead of Set.
	Sources map[string]string
}

// For lists the sets a data source's credentials are looked for in, in
// order, before the environment, and the set after it ("" for none).
func (cs CredentialSets) For(source string) (before []string, after string) {
	key := sourceKey(source)
	for name, set := range cs.Sources {
		if sourceKey(name) == key {
			before = append(before, set)
			break
		}
	}
	if cs.Set != "" && (len(before) == 0 || before[0] != cs.Set) {
		before = append(before, cs.Set)
	}
	if cs.Fallback != NoFallback {
		after = cs.Fallback
	}
	return before, after
}

// Isolated reports whether the session uses only the sets it names.
func (cs CredentialSets) Isolated() bool { return cs.Fallback == NoFallback }

// CredentialSets reads options.secrets; a configuration without it uses the
// environment, then the shared set.
func (c *Config) CredentialSets() CredentialSets {
	cs := CredentialSets{Fallback: DefaultCredentialSet}
	if c == nil || c.Options == nil {
		return cs
	}
	raw, _ := c.Options[SecretsOption].(map[string]interface{})
	if s, ok := raw["set"].(string); ok {
		cs.Set = strings.TrimSpace(s)
	}
	if s, ok := raw["fallback"].(string); ok && strings.TrimSpace(s) != "" {
		cs.Fallback = strings.TrimSpace(s)
	}
	if m, ok := raw["sources"].(map[string]interface{}); ok {
		cs.Sources = map[string]string{}
		for name, v := range m {
			if s, ok := v.(string); ok {
				cs.Sources[name] = strings.TrimSpace(s)
			}
		}
	}
	return cs
}

// ValidCredentialSet reports whether name can name a credential set: 1 to
// 64 lower-case letters, digits, '-' and '_', and not NoFallback.
func ValidCredentialSet(name string) bool {
	if name == "" || len(name) > 64 || name == NoFallback {
		return false
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// loadSecretsSettings checks options.secrets.
func (c *Config) loadSecretsSettings(_ *Config) error {
	raw, ok := c.Options[SecretsOption]
	if !ok {
		return nil
	}
	m, ok := raw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("%s must be an object, such as {set: acme}", SecretsOption)
	}
	invalid := func(where, v string) error {
		return fmt.Errorf("%s.%s: %q is not a credential set name (lower-case letters, digits, '-' and '_')",
			SecretsOption, where, v)
	}
	for k, v := range m {
		switch k {
		case "set":
			if s, ok := v.(string); !ok || !ValidCredentialSet(s) {
				return invalid(k, fmt.Sprint(v))
			}
		case "fallback":
			if s, ok := v.(string); !ok || (s != NoFallback && !ValidCredentialSet(s)) {
				return fmt.Errorf("%s.fallback must name a credential set, or be %s", SecretsOption, NoFallback)
			}
		case "sources":
			srcs, ok := v.(map[string]interface{})
			if !ok {
				return fmt.Errorf("%s.sources maps data source names to sets, such as {Shodan: acme}", SecretsOption)
			}
			for name, set := range srcs {
				if s, ok := set.(string); !ok || !ValidCredentialSet(s) {
					return invalid("sources."+name, fmt.Sprint(set))
				}
			}
		default:
			return fmt.Errorf("%s accepts set, fallback and sources, not %s", SecretsOption, k)
		}
	}
	return nil
}
