// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"sort"
	"strings"
	"unicode"

	"github.com/owasp-amass/amass/v5/config"
)

// EnvPrefix begins the environment variables that give a data source's
// credential: AMASS_SECRET_<SOURCE>_<FIELD>, the source's name in capitals
// with anything but letters and digits as underscores (AMASS_SECRET_SHODAN_APIKEY).
const EnvPrefix = "AMASS_SECRET_"

// account is the name filled credentials are kept under in the session's
// configuration.
const account = "shared"

// SourceKey is how a data source's name reads in an environment variable;
// two names with the same key are the same source.
func SourceKey(source string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToUpper(r)
		}
		return '_'
	}, strings.TrimSpace(source))
}

// envCredentials reads the credentials in the environment, by source.
func envCredentials(environ []string) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || value == "" || !strings.HasPrefix(name, EnvPrefix) {
			continue
		}
		rest := strings.TrimPrefix(name, EnvPrefix)
		i := strings.LastIndexByte(rest, '_')
		if i <= 0 {
			continue
		}
		source, field := rest[:i], strings.ToLower(rest[i+1:])
		if !validField(field) {
			continue
		}
		if out[source] == nil {
			out[source] = map[string]string{}
		}
		out[source][field] = value
	}
	return out
}

// Filled names a data source given credentials and where they came from:
// a credential set's name, or FromEnvironment.
type Filled struct {
	Source string `json:"source"`
	From   string `json:"from"`
}

// FromEnvironment is where credentials given in AMASS_SECRET_* variables
// come from.
const FromEnvironment = "environment"

// Fill gives each data source the configuration has no credentials for
// (credentials a session already carries, such as a job's, come first) those
// of the first provider that has them, in the order the configuration's
// credential sets give (config.CredentialSets.For): the source's own set and
// options.secrets.set in the store, then the environment (EnvPrefix), then
// the fallback set, unless the configuration's fallback is none. A source
// takes all of its credentials from one provider. It returns the sources
// filled, by name.
func Fill(cfg *config.Config, store *Store, environ []string) ([]Filled, error) {
	stored := map[string]map[string]candidate{}
	if store != nil {
		values, _, err := store.Values()
		if err != nil {
			return nil, err
		}
		for set, sources := range values {
			// model API keys are no data source's credentials
			if set == ModelKeySet {
				continue
			}
			stored[set] = map[string]candidate{}
			for source, fields := range sources {
				stored[set][SourceKey(source)] = candidate{name: source, fields: fields}
			}
		}
	}
	env := map[string]candidate{}
	for key, fields := range envCredentials(environ) {
		env[key] = candidate{name: strings.ToLower(key), fields: fields}
	}

	cs := cfg.CredentialSets()
	cfg.Lock()
	defer cfg.Unlock()
	if cfg.DataSrcConfigs == nil {
		cfg.DataSrcConfigs = &config.DataSourceConfig{}
	}
	dsc := cfg.DataSrcConfigs

	var filled []Filled
	for key, name := range candidateNames(stored, env) {
		c, from, ok := pick(cs, name, key, stored, env)
		if !ok {
			continue
		}
		var ds *config.DataSource
		for _, d := range dsc.Datasources {
			if d != nil && SourceKey(d.Name) == key {
				ds = d
				break
			}
		}
		if ds != nil && hasCredentials(ds) {
			continue
		}
		if ds == nil {
			ds = &config.DataSource{Name: c.name}
			dsc.Datasources = append(dsc.Datasources, ds)
		}
		_ = ds.AddCredentials(account, &config.Credentials{Name: ds.Name, Apikey: c.fields["apikey"],
			Secret: c.fields["secret"], Username: c.fields["username"], Password: c.fields["password"]})
		filled = append(filled, Filled{Source: ds.Name, From: from})
	}
	sort.Slice(filled, func(i, j int) bool { return filled[i].Source < filled[j].Source })
	return filled, nil
}

// candidate is one provider's credentials for a data source.
type candidate struct {
	name   string
	fields map[string]string
}

// candidateNames are the data sources any provider has credentials for, by
// SourceKey, each with its name as the store spells it when the store has it.
func candidateNames(stored map[string]map[string]candidate, env map[string]candidate) map[string]string {
	names := map[string]string{}
	for key, c := range env {
		names[key] = c.name
	}
	for _, sources := range stored {
		for key, c := range sources {
			names[key] = c.name
		}
	}
	return names
}

// pick is the credentials a data source takes, and where from.
func pick(cs config.CredentialSets, name, key string, stored map[string]map[string]candidate,
	env map[string]candidate) (candidate, string, bool) {
	before, after := cs.For(name)
	for _, set := range before {
		if c, ok := stored[set][key]; ok {
			return candidate{name: name, fields: c.fields}, set, true
		}
	}
	if !cs.Isolated() {
		if c, ok := env[key]; ok {
			return candidate{name: name, fields: c.fields}, FromEnvironment, true
		}
	}
	if c, ok := stored[after][key]; ok && after != "" {
		return candidate{name: name, fields: c.fields}, after, true
	}
	return candidate{}, "", false
}

// Sources reports, by SourceKey, the providers that have credentials for each
// data source: FromEnvironment, then the credential sets in the store by
// name. The store's secrets are listed, not opened.
func Sources(store *Store, environ []string) (map[string][]string, error) {
	sets := map[string]map[string]bool{}
	if store != nil {
		entries, err := store.List()
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.Set == ModelKeySet {
				continue
			}
			key := SourceKey(e.Source)
			if sets[key] == nil {
				sets[key] = map[string]bool{}
			}
			sets[key][e.Set] = true
		}
	}
	out := map[string][]string{}
	for key := range envCredentials(environ) {
		out[key] = []string{FromEnvironment}
	}
	for key, names := range sets {
		var list []string
		for set := range names {
			list = append(list, set)
		}
		sort.Strings(list)
		out[key] = append(out[key], list...)
	}
	return out, nil
}

// RecordUse journals, in the secrets topic, which provider each data source
// filled for a session took its credentials from, never their values.
func (s *Store) RecordUse(session string, filled []Filled) {
	if s == nil || s.Audit == nil || len(filled) == 0 {
		return
	}
	from := make(map[string]string, len(filled))
	for _, f := range filled {
		from[f.Source] = f.From
	}
	_, _ = s.Audit.Append("use", session, map[string]any{"session": session, "from": from, "key_id": s.Key.ID()})
}

// hasCredentials reports whether a data source has any credential set.
func hasCredentials(ds *config.DataSource) bool {
	for _, c := range ds.Creds {
		if c != nil && (c.Apikey != "" || c.Secret != "" || c.Username != "" || c.Password != "") {
			return true
		}
	}
	return false
}
