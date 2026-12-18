// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

// testEnv is an environment for a test: lookup and setenv over a map.
type testEnv map[string]string

func (e testEnv) lookup(k string) (string, bool) { v, ok := e[k]; return v, ok }

func (e testEnv) setenv(k, v string) error { e[k] = v; return nil }

// A model key is stored under the variable it stands for and given to a
// process that lacks the variable; an exported variable always wins.
func TestModelKeyFillsOnlyAnUnsetVariable(t *testing.T) {
	store := &Store{DB: &FakeDB{}, Key: newKey(t)}
	if err := store.PutModelKey("EXAMPLE_MODEL_KEY", "  stored-value\n", "test"); err != nil {
		t.Fatal(err)
	}
	if err := store.PutModelKey("OTHER_MODEL_KEY", "other-stored", "test"); err != nil {
		t.Fatal(err)
	}

	// unset, empty (as Compose passes ${VAR:-}) and exported
	e := testEnv{"OTHER_MODEL_KEY": "exported", "EMPTY_MODEL_KEY": ""}
	set, err := ExportModelKeys(store, []string{"EXAMPLE_MODEL_KEY", "OTHER_MODEL_KEY", "EMPTY_MODEL_KEY",
		"MISSING_MODEL_KEY"}, e.lookup, e.setenv)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(set, []string{"EXAMPLE_MODEL_KEY"}) {
		t.Errorf("set %v", set)
	}
	if e["EXAMPLE_MODEL_KEY"] != "stored-value" {
		t.Errorf("the stored key is given as %q", e["EXAMPLE_MODEL_KEY"])
	}
	if e["OTHER_MODEL_KEY"] != "exported" {
		t.Error("an exported variable was replaced")
	}
	if _, ok := e["MISSING_MODEL_KEY"]; ok {
		t.Error("a variable with no key stored was set")
	}

	// a nil store sets nothing
	if set, err := ExportModelKeys(nil, []string{"EXAMPLE_MODEL_KEY"}, testEnv{}.lookup, testEnv{}.setenv); set != nil ||
		err != nil {
		t.Errorf("a nil store set %v (%v)", set, err)
	}
}

// Only an environment variable's name can name a model key, and a key under
// another secrets key is reported, not given.
func TestModelKeyNamesAndOtherKeys(t *testing.T) {
	store := &Store{DB: &FakeDB{}, Key: newKey(t)}
	for _, bad := range []string{"", "lower_case", "1STARTS_WITH_DIGIT", "HAS/SLASH", "HAS SPACE"} {
		if err := store.PutModelKey(bad, "value", "test"); err == nil {
			t.Errorf("%q was taken as a variable's name", bad)
		}
	}
	if err := store.PutModelKey("EXAMPLE_MODEL_KEY", " \n", "test"); err == nil {
		t.Error("an empty key was stored")
	}

	if err := store.PutModelKey("EXAMPLE_MODEL_KEY", "stored-value", "test"); err != nil {
		t.Fatal(err)
	}
	other := &Store{DB: store.DB, Key: newKey(t)}
	e := testEnv{}
	if _, err := ExportModelKeys(other, []string{"EXAMPLE_MODEL_KEY"}, e.lookup, e.setenv); err == nil {
		t.Error("a key under another secrets key was not reported")
	}
	if _, ok := e["EXAMPLE_MODEL_KEY"]; ok {
		t.Error("a key under another secrets key was given")
	}
}

// Model keys are no data source's credentials: Fill and Sources leave
// them out.
func TestModelKeysAreNoDataSourceCredentials(t *testing.T) {
	store := &Store{DB: &FakeDB{}, Key: newKey(t)}
	if err := store.PutModelKey("SHODAN", "model-key", "test"); err != nil {
		t.Fatal(err)
	}
	cfg := config.NewConfig()
	filled, err := Fill(cfg, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(filled) != 0 {
		t.Errorf("a model key filled %v", filled)
	}
	sources, err := Sources(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 0 {
		t.Errorf("a model key is listed as a data source's: %v", sources)
	}
}

// The variables are the configuration's: the main model's, when one is
// configured, and the document model's, when it is on.
func TestModelKeyVariables(t *testing.T) {
	cfg := config.NewConfig()
	if got := ModelKeyVariables(cfg, testEnv{}.lookup); len(got) != 0 {
		t.Errorf("no model configured, yet %v", got)
	}

	cfg.AI = &config.AISettings{Provider: "anthropic", Endpoint: "https://api.anthropic.com/v1/messages",
		Model: "example-model", APIKeyEnv: "EXAMPLE_MODEL_KEY",
		Documents: &config.DocumentModelSettings{Enabled: true, Provider: "anthropic", Model: "example-docs-model",
			APIKeyEnv: "DOCS_MODEL_KEY"}}
	if got := ModelKeyVariables(cfg, testEnv{}.lookup); !slices.Equal(got, []string{"EXAMPLE_MODEL_KEY", "DOCS_MODEL_KEY"}) {
		t.Errorf("variables %v", got)
	}

	// the environment's choice of variable wins, as ResolveAISettings has it
	e := testEnv{"AMASS_LLM_API_KEY_ENV": "OVERRIDE_MODEL_KEY"}
	if got := ModelKeyVariables(cfg, e.lookup); !slices.Contains(got, "OVERRIDE_MODEL_KEY") {
		t.Errorf("variables %v", got)
	}

	// an incomplete documents section does not cost the main model its key
	cfg.AI.Documents = &config.DocumentModelSettings{Enabled: true, APIKeyEnv: "DOCS_MODEL_KEY"}
	if got := ModelKeyVariables(cfg, testEnv{}.lookup); !slices.Contains(got, "EXAMPLE_MODEL_KEY") {
		t.Errorf("variables with an incomplete documents section %v", got)
	}

	cfg.AI.APIKeyEnv = ""
	cfg.AI.Documents = nil
	if got := ModelKeyVariables(cfg, testEnv{}.lookup); !slices.Equal(got, []string{DefaultModelKeyVariable}) {
		t.Errorf("variables %v", got)
	}
}
