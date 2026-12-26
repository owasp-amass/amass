// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

func newKey(t *testing.T) *Key {
	t.Helper()
	enc, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeySealsUnderTheName(t *testing.T) {
	k := newKey(t)
	ct, nonce, err := k.seal("Shodan/apikey", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.open("Shodan/apikey", ct, nonce); err != nil || string(got) != "v" {
		t.Fatalf("open = %q, %v", got, err)
	}
	// a ciphertext moved to another name does not open
	if _, err := k.open("Censys/apikey", ct, nonce); err == nil {
		t.Fatal("a ciphertext opened under another name")
	}
	if _, err := newKey(t).open("Shodan/apikey", ct, nonce); err == nil {
		t.Fatal("a ciphertext opened under another key")
	}
}

func TestParseAndLoadKey(t *testing.T) {
	if _, err := ParseKey("c2hvcnQ="); err == nil {
		t.Fatal("a short key was accepted")
	}
	enc, _ := NewKey()
	a, _ := ParseKey(enc)
	b, _ := ParseKey(enc + "\n")
	if a.ID() != b.ID() || len(a.ID()) != 16 {
		t.Fatalf("IDs %q and %q", a.ID(), b.ID())
	}

	none := func(string) (string, bool) { return "", false }
	if k, err := LoadKey(none); k != nil || err != nil {
		t.Fatalf("LoadKey with nothing set = %v, %v", k, err)
	}

	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(enc+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile := func(n string) (string, bool) { return path, n == KeyFileEnv }
	if k, err := LoadKey(fromFile); err != nil || k.ID() != a.ID() {
		t.Fatalf("LoadKey from the file = %v, %v", k, err)
	}
	fromEnv := func(n string) (string, bool) { return enc, n == KeyEnv }
	if k, err := LoadKey(fromEnv); err != nil || k.ID() != a.ID() {
		t.Fatalf("LoadKey from the environment = %v, %v", k, err)
	}
}

func TestStore(t *testing.T) {
	db := &FakeDB{}
	k := newKey(t)
	if Open(db, nil) != nil {
		t.Fatal("a store opened without a key")
	}
	s := Open(db, k)

	if err := s.Put("", "Shodan", "APIKey", "k1", "tester"); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("", "Shodan", "token", "x", "tester"); err == nil {
		t.Fatal("an unknown field was stored")
	}
	if err := s.Put("", "a/b", "apikey", "x", "tester"); err == nil {
		t.Fatal("a source with a slash was stored")
	}
	_ = s.Put("", "Censys", "username", "u", "tester")
	_ = s.Put("", "Censys", "password", "p", "tester")

	entries, err := s.List()
	if err != nil || len(entries) != 3 || entries[0].Source != "Censys" || entries[2].Field != "apikey" ||
		entries[2].KeyID != k.ID() {
		t.Fatalf("List = %+v, %v", entries, err)
	}

	values, skipped, err := s.Values()
	if err != nil || skipped != 0 || values["shared"]["Shodan"]["apikey"] != "k1" || values["shared"]["Censys"]["password"] != "p" {
		t.Fatalf("Values = %v, %d, %v", values, skipped, err)
	}
	if n := len(db.Records()); n != 3 {
		t.Fatalf("%d audit records, want 3", n)
	}
	for _, r := range db.Records() {
		if r.Topic != "secrets" {
			t.Fatalf("audit record in topic %q", r.Topic)
		}
	}

	if err := s.Delete("", "Censys", "password", "tester"); err != nil {
		t.Fatal(err)
	}
	if values, _, _ = s.Values(); values["shared"]["Censys"]["password"] != "" {
		t.Fatal("a deleted secret remains")
	}
}

func TestRotate(t *testing.T) {
	db := &FakeDB{}
	old, next := newKey(t), newKey(t)
	s := Open(db, old)
	_ = s.Put("", "Shodan", "apikey", "k1", "tester")
	// a secret under a third key is left as it is
	_ = Open(db, newKey(t)).Put("", "Censys", "apikey", "k2", "tester")

	rotated, skipped, err := s.Rotate(next, "tester")
	if err != nil || rotated != 1 || skipped != 1 {
		t.Fatalf("Rotate = %d, %d, %v", rotated, skipped, err)
	}
	if values, _, _ := Open(db, next).Values(); values["shared"]["Shodan"]["apikey"] != "k1" {
		t.Fatalf("the new key opens %v", values)
	}
	if values, _, _ := s.Values(); len(values) != 0 {
		t.Fatalf("the old key still opens %v", values)
	}
}

func TestFillPrecedence(t *testing.T) {
	db := &FakeDB{}
	s := Open(db, newKey(t))
	_ = s.Put("", "Shodan", "apikey", "from-store", "tester")
	_ = s.Put("", "Censys", "apikey", "from-store", "tester")
	_ = s.Put("", "VirusTotal", "apikey", "from-store", "tester")

	cfg := config.NewConfig()
	cfg.DataSrcConfigs = &config.DataSourceConfig{
		Datasources: []*config.DataSource{
			{Name: "Shodan", Creds: map[string]*config.Credentials{"mine": {Apikey: "from-config"}}},
			{Name: "Censys"},
		}}
	environ := []string{"AMASS_SECRET_CENSYS_APIKEY=from-env", "AMASS_SECRET_CENSYS_TOKEN=ignored",
		"AMASS_SECRET_NETLAS_APIKEY=from-env", "OTHER=x"}

	filled, err := Fill(cfg, s, environ)
	if err != nil {
		t.Fatal(err)
	}
	if len(filled) != 3 {
		t.Fatalf("filled %v", filled)
	}

	get := func(name string) *config.Credentials { return cfg.DataSrcConfigs.GetCredentials(name) }
	if c := get("Shodan"); c.Apikey != "from-config" {
		t.Fatalf("the session's own credentials lost to %q", c.Apikey)
	}
	if c := get("Censys"); c.Apikey != "from-env" {
		t.Fatalf("Censys has %q, want the environment's", c.Apikey)
	}
	if c := get("VirusTotal"); c == nil || c.Apikey != "from-store" {
		t.Fatalf("VirusTotal has %+v, want the store's", c)
	}
	if ds := cfg.GetDataSourceConfig("netlas"); ds == nil || ds.Creds[account].Apikey != "from-env" {
		t.Fatalf("netlas = %+v", ds)
	}

	if filled[0].Source != "Censys" || filled[0].From != FromEnvironment || filled[1].From != "shared" {
		t.Fatalf("filled from %+v", filled)
	}

	sources, err := Sources(s, environ)
	if err != nil || strings.Join(sources["CENSYS"], ",") != "environment,shared" ||
		strings.Join(sources["VIRUSTOTAL"], ",") != "shared" || strings.Join(sources["NETLAS"], ",") != "environment" {
		t.Fatalf("Sources = %v, %v", sources, err)
	}
}

// A session takes each source's credentials from its own set, then the
// configuration's set, then the environment, then the fallback set; with no
// fallback, only from the sets it names.
func TestFillCredentialSets(t *testing.T) {
	db := &FakeDB{}
	s := Open(db, newKey(t))
	_ = s.Put("", "Shodan", "apikey", "shared-shodan", "tester")
	_ = s.Put("acme", "Shodan", "apikey", "acme-shodan", "tester")
	_ = s.Put("", "Censys", "apikey", "shared-censys", "tester")
	_ = s.Put("trial", "Censys", "apikey", "trial-censys", "tester")
	_ = s.Put("", "VirusTotal", "apikey", "shared-vt", "tester")
	_ = s.Put("", "SecurityTrails", "apikey", "shared-st", "tester")
	environ := []string{"AMASS_SECRET_SECURITYTRAILS_APIKEY=env-st"}

	if name := Name("acme", "Shodan", "APIKey"); name != "acme/Shodan/apikey" {
		t.Fatalf("Name = %q", name)
	}
	if err := s.Put("Acme", "Shodan", "apikey", "x", "tester"); err == nil {
		t.Fatal("a set name in capitals was accepted")
	}
	if entries, _ := s.List(); len(entries) != 6 || entries[0].Set != "acme" {
		t.Fatalf("List = %+v", entries)
	}

	fill := func(opts map[string]interface{}) map[string]string {
		cfg := config.NewConfig()
		cfg.Options[config.SecretsOption] = opts
		filled, err := Fill(cfg, s, environ)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, f := range filled {
			out[f.Source] = f.From + ":" + cfg.DataSrcConfigs.GetCredentials(f.Source).Apikey
		}
		return out
	}

	got := fill(map[string]interface{}{"set": "acme", "sources": map[string]interface{}{"censys": "trial"}})
	want := map[string]string{"Shodan": "acme:acme-shodan", "Censys": "trial:trial-censys",
		"VirusTotal": "shared:shared-vt", "SecurityTrails": "environment:env-st"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s from %q, want %q", k, got[k], v)
		}
	}

	got = fill(map[string]interface{}{"set": "acme", "fallback": "none"})
	if len(got) != 1 || got["Shodan"] != "acme:acme-shodan" {
		t.Errorf("with no fallback, filled %v", got)
	}

	s.RecordUse("session-1", []Filled{{Source: "Shodan", From: "acme"}})
	last := db.Records()[len(db.Records())-1]
	if last.Topic != "secrets" || last.Kind != "use" || strings.Contains(string(last.Data), "acme-shodan") {
		t.Errorf("use record = %+v", last)
	}
}
