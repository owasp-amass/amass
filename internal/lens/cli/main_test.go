// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"os"
	"testing"
)

// TestMain gives the commands an empty user folder, so no test reads the
// configuration or the database of whoever runs it.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "amass-home")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		_ = os.Setenv(name, home)
	}
	_ = os.Unsetenv("AMASS_CONFIG")

	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}
