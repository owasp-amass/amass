// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"os"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/secrets"
)

// fillCredentials gives the data sources the session's configuration has
// no credentials for those of the credential sets it names
// (options.secrets), the engine's environment and, when the engine has the
// secrets key, the sets stored encrypted in the session's database, so
// engines on one database share the keys set once. It logs and journals
// where each source's credentials came from, never their values. The model
// API keys the engine's environment lacks are read from the store too
// (secrets.ExportModelKeys).
func (s *Session) fillCredentials() {
	key, err := secrets.LoadKey(os.LookupEnv)
	if err != nil {
		s.log.Warn("the secrets key could not be loaded", "error", err)
	}
	store := secrets.Open(s.db, key)
	// the model keys the engine was not given are read from the store, so
	// the main and document models work without the variables exported
	if set, err := secrets.ExportModelKeys(store, secrets.ModelKeyVariables(s.cfg, os.LookupEnv), os.LookupEnv,
		os.Setenv); err != nil {
		s.log.Warn("a stored model key could not be read", "error", err)
	} else if len(set) > 0 {
		s.log.Info("model keys read from the secrets store", "variables", strings.Join(set, ", "))
	}
	filled, err := secrets.Fill(s.cfg, store, os.Environ())
	if err != nil {
		s.log.Warn("stored credentials could not be read", "error", err)
		return
	}
	if len(filled) == 0 {
		return
	}

	from := make([]string, 0, len(filled))
	for _, f := range filled {
		from = append(from, f.Source+" ("+f.From+")")
	}
	s.log.Info("data source credentials", "sources", strings.Join(from, ", "))
	store.RecordUse(s.ID().String(), filled)
}
