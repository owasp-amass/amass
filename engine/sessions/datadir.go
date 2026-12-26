// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"sync/atomic"

	"github.com/owasp-amass/amass/v5/config"
)

var dataDir atomic.Pointer[string]

// SetDataDir sets the directory, given to the engine as -dir, that holds what
// its sessions keep on disk: the local database, the review journal and the
// temporary files.
func SetDataDir(dir string) {
	dataDir.Store(&dir)
}

// DataDir returns the engine's directory: SetDataDir's, else the default.
func DataDir() string {
	if dir := dataDir.Load(); dir != nil {
		return config.OutputDirectory(*dir)
	}
	return config.OutputDirectory()
}
