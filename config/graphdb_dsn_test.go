// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net/url"
	"testing"
)

// A password may hold any character, and the connection string's own
// parameters reach the database.
func TestPostgresDSN(t *testing.T) {
	c := NewConfig()
	c.Options = map[string]interface{}{"database": "postgres://amass:p%40ss%2Fw%3Ford%23@db.example.com:5433/assetdb" +
		"?sslmode=verify-full&sslrootcert=%2Fetc%2Fca.pem"}
	if err := c.loadDatabaseSettings(c); err != nil || len(c.GraphDBs) != 1 {
		t.Fatalf("the setting was not read: %v", err)
	}
	u, err := url.Parse(c.GraphDBs[0].PostgresDSN())
	if err != nil {
		t.Fatal(err)
	}
	if pass, _ := u.User.Password(); pass != "p@ss/w?ord#" || u.Host != "db.example.com:5433" || u.Path != "/assetdb" {
		t.Errorf("the connection string names %s at %s%s", pass, u.Host, u.Path)
	}
	if q := u.Query(); q.Get("sslmode") != "verify-full" || q.Get("sslrootcert") != "/etc/ca.pem" {
		t.Errorf("the parameters are %v", q)
	}

	plain := &Database{Username: "amass", Host: "2001:db8::5", Port: "5432", DBName: "assetdb"}
	if got, want := plain.PostgresDSN(), "postgres://amass@[2001:db8::5]:5432/assetdb?sslmode=prefer"; got != want {
		t.Errorf("PostgresDSN = %s, want %s", got, want)
	}
}
