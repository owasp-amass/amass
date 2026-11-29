// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"
)

func TestGetDataSourceConfig(t *testing.T) {
	c := NewConfig()

	// Scenario 1: Empty DataSourceConfig
	c.DataSrcConfigs = &DataSourceConfig{}
	if dsc := c.GetDataSourceConfig("nonexistent"); dsc != nil {
		t.Errorf("GetDataSourceConfig returned a non-nil value when provided an nonexistent argument")
	}

	// Scenario 2: DataSource with no creds
	nameNoCreds := "testNoCreds"
	c.DataSrcConfigs.Datasources = []*DataSource{
		{
			Name: nameNoCreds,
		},
	}
	if dsc := c.GetDataSourceConfig(nameNoCreds); dsc == nil || dsc.Name != nameNoCreds {
		t.Errorf("GetDataSourceConfig returned an error when provided a valid argument with no creds")
	}

	// Scenario 3: DataSource with empty creds
	nameEmptyCreds := "testEmptyCreds"
	creds := make(map[string]*Credentials)
	c.DataSrcConfigs.Datasources = []*DataSource{
		{
			Name:  nameEmptyCreds,
			Creds: creds,
		},
	}
	if dsc := c.GetDataSourceConfig(nameEmptyCreds); dsc == nil || dsc.Name != nameEmptyCreds {
		t.Errorf("GetDataSourceConfig returned an error when provided a valid argument with empty creds")
	}

	// Scenario 4: DataSource with creds
	nameWithCreds := "testWithCreds"
	creds["key"] = &Credentials{
		Username: "user",
		Password: "pass",
	}
	c.DataSrcConfigs.Datasources = []*DataSource{
		{
			Name:  nameWithCreds,
			Creds: creds,
		},
	}
	if dsc := c.GetDataSourceConfig(nameWithCreds); dsc == nil || dsc.Name != nameWithCreds {
		t.Errorf("GetDataSourceConfig returned an error when provided a valid argument with creds")
	}
}

func TestAddCredentials(t *testing.T) {
	name := "test"
	c := NewConfig()

	// Add a DataSource to the Config object to use it in the test
	c.DataSrcConfigs = &DataSourceConfig{
		Datasources: []*DataSource{
			{
				Name: name,
			},
		},
	}

	dsc := c.GetDataSourceConfig(name)

	if err := dsc.AddCredentials("account1", &Credentials{Username: "username", Password: "password"}); err != nil {
		t.Errorf("AddCredentials returned an error when provided an valid arguments: %v", err)
	}

	if dsc.Creds["account1"].Username != "username" {
		t.Errorf("AddCredentials failed to enter the new credentials into the data source configuration")
	}
}

func TestGetCredentials(t *testing.T) {
	c := NewConfig()

	// Add a DataSource with credentials to the Config object to use it in the test
	c.DataSrcConfigs = &DataSourceConfig{
		Datasources: []*DataSource{
			{
				Name: "test",
				Creds: map[string]*Credentials{
					"account1": {
						Username: "username",
						Password: "password",
					},
				},
			},
		},
	}
	dsc := c.DataSrcConfigs

	// Pass the name of the data source when calling GetCredentials
	if creds := dsc.GetCredentials("test"); creds == nil || creds.Username != "username" {
		t.Errorf("GetCredentials returned an error when provided a valid argument")
	}
}

// A transformation names an opt-in data source only by its own key.
func TestNamesTransformation(t *testing.T) {
	c := NewConfig()
	c.Transformations = map[string]*Transformation{
		"Identifier->XposedOrNot": {},
		"FQDN->ALL":               {},
	}
	for key, tr := range c.Transformations {
		if err := tr.Split(key); err != nil {
			t.Fatal(err)
		}
	}
	if !c.NamesTransformation("Identifier", "XposedOrNot") {
		t.Error("the named transformation was not found")
	}
	if c.NamesTransformation("FQDN", "XposedOrNot") {
		t.Error("an ->ALL transformation named a data source")
	}
}

// A data source's name matches without regard to case or punctuation, as an
// environment variable spells it.
func TestGetDataSourceConfigByKey(t *testing.T) {
	c := NewConfig()
	c.DataSrcConfigs = &DataSourceConfig{Datasources: []*DataSource{{Name: "docker_hub_users"}}}
	if ds := c.GetDataSourceConfig("Docker-Hub-Users"); ds == nil {
		t.Error("the environment's spelling of the name did not match")
	}
	if ds := c.GetDataSourceConfig("Docker-Hub"); ds != nil {
		t.Error("a different name matched")
	}
}
