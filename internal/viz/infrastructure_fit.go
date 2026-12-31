// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"strings"

	"github.com/owasp-amass/amass/v6/internal/lens"
)

// networkSample is how many paths into each network are drawn when a
// drawing cannot hold them all: enough to see what is there, and few enough
// to see the network.
const networkSample = 25

// InfrastructureFit returns the hosting paths of a report whose drawing
// holds at most the given number of assets, the subject counted: all of
// them when they fit, or a sample from each network (or party, where no
// network is known). Paths are taken whole, so nothing drawn is without
// what it leads to, and in turn from each network, so that every one is
// drawn before one with thousands of names has more.
func InfrastructureFit(paths []lens.HostingPath, most int) []lens.HostingPath {
	all := map[string]bool{}
	for _, p := range paths {
		for _, a := range pathAssets(p) {
			all[a] = true
		}
	}
	if len(all) < most {
		return paths
	}

	groups := map[string][]int{}
	var order []string
	for i, p := range paths {
		key := p.CIDR + "\x00" + p.ASN
		if p.CIDR == "" {
			key += "\x00" + p.Party
		}
		if groups[key] == nil {
			order = append(order, key)
		}
		if len(groups[key]) < networkSample {
			groups[key] = append(groups[key], i)
		}
	}

	drawn := map[string]bool{}
	used := 1
	take := make([]bool, len(paths))
	for left := true; left; {
		left = false
		for _, key := range order {
			if len(groups[key]) == 0 {
				continue
			}
			i := groups[key][0]
			groups[key] = groups[key][1:]
			var fresh []string
			for _, a := range pathAssets(paths[i]) {
				if !drawn[a] {
					fresh = append(fresh, a)
				}
			}
			if used+len(fresh) > most {
				// a later path of the network can share more of what is drawn,
				// but reading on for one is not worth it
				groups[key] = nil
				continue
			}
			for _, a := range fresh {
				drawn[a] = true
			}
			used += len(fresh)
			take[i], left = true, true
		}
	}

	var out []lens.HostingPath
	for i, p := range paths {
		if take[i] {
			out = append(out, p)
		}
	}
	return out
}

// pathAssets are the assets InfrastructureGraph draws for a path, as it
// tells them apart: by layer and label.
func pathAssets(p lens.HostingPath) []string {
	out := []string{LayerName + "\x00" + p.Name}
	for _, a := range p.Aliases {
		out = append(out, LayerAlias+"\x00"+a)
	}
	for _, a := range [][2]string{{LayerAddress, p.Address}, {LayerNetwork, p.CIDR}, {LayerSystem, p.ASN},
		{LayerProvider, p.HolderID}} {
		if a[1] != "" {
			out = append(out, strings.Join(a[:], "\x00"))
		}
	}
	return out
}
