// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestAddressesListsPublicIPsAndPrefixes(t *testing.T) {
	c, _ := testClient(t, testAccount)
	got, err := c.Addresses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, a := range got.Addresses {
		lines = append(lines, fmt.Sprintf("%s %s %s %v", a.Name, a.Address, a.FQDN, a.Attached))
	}
	want := "web 198.51.100.20 web.eastus.cloudapp.example true\nspare 198.51.100.21  false\nnew   false"
	if strings.Join(lines, "\n") != want {
		t.Errorf("addresses\n%s\nwant\n%s", strings.Join(lines, "\n"), want)
	}
	if strings.Join(got.Prefixes, ",") != "203.0.113.0/28" {
		t.Errorf("prefixes %v", got.Prefixes)
	}
}
