// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package afmt

import "runtime/debug"

// version is the release's tag, set by the linker: -ldflags "-X
// github.com/owasp-amass/amass/v5/internal/afmt.version=v1.2.3". Releases
// and images set it; any other build leaves it empty.
var version string

// Version is the version of Amass this program was built from.
var Version = buildVersion(version, debug.ReadBuildInfo)

// buildVersion returns the version the linker set, or the one Go recorded in
// the program: the tag for "go install ...@tag", or a version that names the
// commit for a build of a checkout. A program that records neither is "devel".
func buildVersion(linked string, read func() (*debug.BuildInfo, bool)) string {
	if linked != "" {
		return linked
	}
	if info, ok := read(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "devel"
}
