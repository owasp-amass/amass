// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"path/filepath"
	"testing"
)

// The data file is in the data directory a command was given, unless the
// environment names another.
func TestPathIn(t *testing.T) {
	t.Setenv(DataEnv, "")
	if got, want := PathIn("/data/amass"), filepath.Join("/data/amass", "vulnerabilities.json"); got != want {
		t.Errorf("PathIn = %q, want %q", got, want)
	}
	if PathIn("") != DefaultPath() {
		t.Errorf("without a directory: %q, want the default %q", PathIn(""), DefaultPath())
	}
	t.Setenv(DataEnv, "/elsewhere/v.json")
	if got := PathIn("/data/amass"); got != "/elsewhere/v.json" {
		t.Errorf("the environment was not followed: %q", got)
	}
}
