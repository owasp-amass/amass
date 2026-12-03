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
// where each source's credentials came from, never their values.
func (s *Session) fillCredentials() {
	key, err := secrets.LoadKey(os.LookupEnv)
	if err != nil {
		s.log.Warn("the secrets key could not be loaded", "error", err)
	}
	store := secrets.Open(s.db, key)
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
