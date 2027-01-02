// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/vuln"
)

// useVulnData points the vulnerable lens at path when one was given, or at
// the file of the data directory dir when that was.
func useVulnData(path, dir string) {
	if path == "" && dir != "" {
		path = vuln.PathIn(dir)
	}
	if path != "" {
		lens.VulnDataPath = func() string { return path }
	}
}
