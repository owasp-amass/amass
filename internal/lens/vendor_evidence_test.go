// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import "testing"

// Rackspace serves every Cloud DNS customer from the same name servers, so
// sharing them is no evidence of a common owner.
func TestRackspaceNameServersAreShared(t *testing.T) {
	for _, host := range []string{"ns.rackspace.com", "NS2.rackspace.com", "dns1.stabletransit.com",
		"dns2.stabletransit.com"} {
		p, ok := nameServerProvider(host)
		if !ok || p.Assignment != AssignmentShared {
			t.Errorf("%s = %+v, %v; want Rackspace's shared name servers", host, p, ok)
		}
	}
	for _, host := range []string{"ns3.rackspace.com", "ns.rackspace.com.example", "dns3.stabletransit.com"} {
		if _, ok := nameServerProvider(host); ok {
			t.Errorf("%s is taken for a Rackspace name server", host)
		}
	}
}

// The owner domain an ads.txt names and the seller domains the ad systems
// give for its accounts are one finding: a sales house that runs a site's
// ads is usually both, so together they count as one of them.
func TestAdsOwnerAndSellerDomainsCountOnce(t *testing.T) {
	both, strong := HorizontalScore([]string{SigAdsOwnerDomain, SigAdsSellerDomain}, nil)
	one, _ := HorizontalScore([]string{SigAdsOwnerDomain}, nil)
	if both != one || strong {
		t.Errorf("owner and seller domain = %d (strong %v), owner domain alone = %d; want one finding", both, strong, one)
	}
}
