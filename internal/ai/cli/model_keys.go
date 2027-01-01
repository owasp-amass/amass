// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/owasp-amass/amass/v6/config"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
	"github.com/owasp-amass/amass/v6/internal/secrets"
	"github.com/owasp-amass/amass/v6/internal/tools"
)

// storedModelKeys gives the command the model keys it needs that its
// environment lacks, from the secrets store of the configuration's Asset
// Database, when it has the secrets key (secrets.ExportModelKeys). The
// database is opened only when a key is missing.
func storedModelKeys(cfg *config.Config, variables []string, errout io.Writer) {
	var missing []string
	for _, v := range variables {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if val, ok := os.LookupEnv(v); !ok || strings.TrimSpace(val) == "" {
			missing = append(missing, v)
		}
	}
	if len(missing) == 0 {
		return
	}

	key, err := secrets.LoadKey(os.LookupEnv)
	if err != nil {
		_, _ = fmt.Fprintln(errout, "the secrets key could not be loaded:", amasshttp.Scrub(err.Error()))
		return
	}
	if key == nil {
		return
	}
	repo, err := tools.OpenGraphDatabase(cfg)
	if err != nil {
		return
	}
	defer func() { _ = repo.Close() }()

	if _, err := secrets.ExportModelKeys(secrets.Open(repo, key), missing, os.LookupEnv, os.Setenv); err != nil {
		_, _ = fmt.Fprintln(errout, "a stored model key could not be read:", amasshttp.Scrub(err.Error()))
	}
}
