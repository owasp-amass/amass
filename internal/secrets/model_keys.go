// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/asset-db/repository"
)

// A model's API key, such as the Anthropic key the main model or the
// document model is configured to read (options.ai.api_key_env), may be kept
// in the store as well as in the environment. It is kept in ModelKeySet under
// the name of the variable it stands for, so a process that is not given the
// variable reads it from the store instead: an exported variable always
// wins. The key is never written anywhere else: it is given to the process
// that reads it, in its own environment, and to no other.

// ModelKeySet is the credential set model API keys are kept in. Data
// sources never take credentials from it (Fill).
const ModelKeySet = "models"

// modelKeyField is the field a model API key is kept under.
const modelKeyField = "apikey"

// DefaultModelKeyVariable is the variable the main model reads its key from
// when the configuration names none (ai.MainModel).
const DefaultModelKeyVariable = "AMASS_LLM_API_KEY"

// variableName is what an environment variable's name may be.
var variableName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// ValidModelKeyVariable reports whether name can name the environment
// variable a model key stands for: capital letters, digits and '_', not
// starting with a digit.
func ValidModelKeyVariable(name string) bool {
	return len(name) <= 128 && variableName.MatchString(name)
}

// PutModelKey stores the API key the variable stands for, encrypted,
// replacing an earlier one; actor names who set it.
func (s *Store) PutModelKey(variable, value, actor string) error {
	if !ValidModelKeyVariable(variable) {
		return fmt.Errorf("%q is not an environment variable's name (capital letters, digits and '_')", variable)
	}
	if value = strings.TrimSpace(value); value == "" {
		return errors.New("no key to store")
	}
	return s.Put(ModelKeySet, variable, modelKeyField, value, actor)
}

// ModelKey returns the API key stored for the variable, and false when none
// is.
func (s *Store) ModelKey(variable string) (string, bool, error) {
	if !ValidModelKeyVariable(variable) {
		return "", false, nil
	}
	name := Name(ModelKeySet, variable, modelKeyField)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	all, err := s.DB.ListSecrets(ctx)
	if err != nil {
		return "", false, err
	}
	for _, sec := range all {
		if sec.Name != name {
			continue
		}
		if sec.KeyID != s.Key.ID() {
			return "", false, fmt.Errorf("the key stored for %s is encrypted under another secrets key", variable)
		}
		plain, err := s.Key.open(name, sec.Ciphertext, sec.Nonce)
		if err != nil {
			return "", false, fmt.Errorf("the key stored for %s does not open: %w", variable, err)
		}
		return strings.TrimSpace(string(plain)), true, nil
	}
	return "", false, nil
}

// ModelKeyVariables are the variables the configuration's models read their
// API keys from: the main model's (options.ai.api_key_env, AMASS_LLM_API_KEY_ENV
// or DefaultModelKeyVariable), when a main model is configured, and the
// document model's, when it is on.
func ModelKeyVariables(cfg *config.Config, lookup func(string) (string, bool)) []string {
	var out []string
	add := func(name string) {
		if name = strings.TrimSpace(name); name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}

	var base config.AISettings
	if cfg != nil && cfg.AI != nil {
		base = *cfg.AI
	}
	// a settings error elsewhere (such as an incomplete documents section)
	// is no reason to leave the main model without its key: the settings
	// are returned with the environment applied either way
	if s, _ := config.ResolveAISettings(base, lookup); strings.TrimSpace(s.Model) != "" &&
		strings.TrimSpace(s.Endpoint) != "" {
		if s.APIKeyEnv != "" {
			add(s.APIKeyEnv)
		} else {
			add(DefaultModelKeyVariable)
		}
	}
	if cfg != nil && cfg.AI.DocumentModelEnabled() {
		add(cfg.AI.Documents.APIKeyEnv)
	}
	return out
}

// ExportModelKeys sets each of the variables that the environment does not
// give (lookup finds it unset or empty) to the model key stored for it, with
// setenv, and returns the variables it set. A variable with no key stored is
// left as it is. A nil store sets nothing.
func ExportModelKeys(store *Store, variables []string, lookup func(string) (string, bool),
	setenv func(string, string) error) ([]string, error) {
	if store == nil {
		return nil, nil
	}

	var set []string
	var errs []error
	for _, v := range variables {
		if cur, ok := lookup(v); ok && strings.TrimSpace(cur) != "" {
			continue
		}
		key, ok, err := store.ModelKey(v)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok {
			continue
		}
		if err := setenv(v, key); err != nil {
			errs = append(errs, err)
			continue
		}
		set = append(set, v)
	}
	return set, errors.Join(errs...)
}

// LoadModelKeys gives this process the model keys stored in repo's secret
// store that its configuration needs and its environment lacks, when it has
// the secrets key (LoadKey), and returns the variables it set.
func LoadModelKeys(repo repository.Repository, cfg *config.Config, lookup func(string) (string, bool),
	setenv func(string, string) error) ([]string, error) {
	key, err := LoadKey(lookup)
	if err != nil {
		return nil, err
	}
	return ExportModelKeys(Open(repo, key), ModelKeyVariables(cfg, lookup), lookup, setenv)
}
