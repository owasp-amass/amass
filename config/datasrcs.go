// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"
	"unicode"
)

// DataSource holds a data source's credentials for a session. They are not
// read from any file: the engine fills them from the environment and the
// Asset Database's encrypted store (internal/secrets) when a session starts.
// A data source's TTL is its transformation's (FQDN->Shodan: {ttl: …}).
type DataSource struct {
	Name  string                  `yaml:"name,omitempty" json:"name,omitempty"`
	Creds map[string]*Credentials `yaml:"creds,omitempty" json:"creds,omitempty"`
}

// Credentials contains values required for authenticating with web APIs.
type Credentials struct {
	Name     string `yaml:"-" json:"-"`
	Username string `yaml:"username,omitempty" json:"username,omitempty"`
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
	Apikey   string `yaml:"apikey,omitempty" json:"apikey,omitempty"`
	Secret   string `yaml:"secret,omitempty" json:"secret,omitempty"`
}

// DataSourceConfig holds the credentials of the session's data sources.
type DataSourceConfig struct {
	Datasources []*DataSource `yaml:"datasources,omitempty" json:"datasources,omitempty"`
}

// GetDataSourceConfig returns the credentials of the named data source.
// Names match without regard to case or punctuation, as the environment
// spells them (Docker-Hub-Users is AMASS_SECRET_DOCKER_HUB_USERS_…).
func (c *Config) GetDataSourceConfig(source string) *DataSource {
	c.Lock()
	defer c.Unlock()

	key := sourceKey(source)
	if key == "" || c.DataSrcConfigs == nil {
		return nil
	}
	for _, src := range c.DataSrcConfigs.Datasources {
		if src != nil && sourceKey(src.Name) == key {
			return src
		}
	}
	return nil
}

// sourceKey is a data source's name in lower case, letters and digits only.
func sourceKey(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, name)
}

// AddCredentials adds the Credentials provided to the configuration.
func (ds *DataSource) AddCredentials(accountName string, cred *Credentials) error {
	if accountName == "" || ds == nil {
		return fmt.Errorf("AddCredentials: The accountName argument is invalid")
	}

	if ds.Creds == nil {
		ds.Creds = make(map[string]*Credentials)
	}

	ds.Creds[accountName] = cred
	return nil
}

// GetCredentials returns the first set of Credentials associated with the given DataSource name.
func (dsc *DataSourceConfig) GetCredentials(dsName string) *Credentials {
	if dsc == nil || dsc.Datasources == nil {
		return nil
	}

	for _, src := range dsc.Datasources {
		if src.Name == dsName && src.Creds != nil {
			for _, creds := range src.Creds {
				return creds // Return the first set of credentials found
			}
		}
	}
	return nil
}
