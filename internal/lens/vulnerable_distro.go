// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"

	"github.com/owasp-amass/amass/v5/internal/vuln"
)

// distroNames are the families' names for the report.
var distroNames = map[string]string{vuln.FamilyDebian: "Debian", vuln.FamilyUbuntu: "Ubuntu",
	vuln.FamilyRedHat: "Red Hat"}

// judgeByDistribution sorts a version's CVEs by its distribution's data:
// those open or not listed in it, those a distribution update fixes, and those
// the distribution settled (not affected, or fixed in the package the
// banner names). Without a family, or without its data, they all stand,
// and the note says why.
func judgeByDistribution(v *VulnerableSoftware, data *vuln.Data, family string) {
	switch {
	case v.Distribution == "":
		return
	case family == "":
		v.DistroNote = v.Distribution + " backports fixes without changing the version, and its own errata " +
			"are not read, so these are matched by version alone"
		return
	}

	ids := make([]string, 0, len(v.CVEs))
	for _, m := range v.CVEs {
		ids = append(ids, m.CVE)
	}

	verdicts := data.Judge(v.Product, vuln.DistroServer{Family: family, Upstream: v.Version, Package: v.Package},
		ids)
	if verdicts == nil {
		v.DistroNote = fmt.Sprintf("no %s security data has been fetched for it yet: run `amass vuln-update`",
			distroNames[family])
		return
	}

	var still []vuln.Match
	for _, m := range v.CVEs {
		verdict := verdicts[m.CVE]
		m.Distro = &verdict
		if len(v.Releases) == 0 {
			v.Releases = verdict.Releases
		}

		switch verdict.Verdict {
		case vuln.VerdictNotAffected, vuln.VerdictFixed:
			v.Settled = append(v.Settled, m)
		case vuln.VerdictUpdate:
			v.Update = append(v.Update, m)
		default:
			still = append(still, m)
		}
	}

	v.CVEs = still
}

// unlisted counts the CVEs the distribution's records say nothing of: they
// rest on the version alone, so they are told apart from the open ones.
func (s VulnerableSoftware) unlisted() int {
	n := 0
	for _, m := range s.CVEs {
		if m.Distro != nil && m.Distro.Verdict == vuln.VerdictUntracked {
			n++
		}
	}
	return n
}
