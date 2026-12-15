// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package gcloud

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// A project's external addresses are its reserved ones, its instances'
// and its external load balancers'; an internal one is not.
func TestAddressesListsExternalIPs(t *testing.T) {
	got, err := testClient(t, testKey(t), "", ComputeScope).Addresses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, a := range got {
		lines = append(lines, fmt.Sprintf("%s %s %s %v", a.Kind, a.Holder, a.Address, a.Attached))
	}
	sort.Strings(lines)
	want := []string{
		"forwarding-rule web-lb 198.51.100.32 true",
		"instance vm-1 198.51.100.31 true",
		"instance vm-1 2001:db8::31 true",
		"reserved spare 198.51.100.30 false",
		"reserved used 198.51.100.29 true",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("addresses\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestNewAsksOnlyForAReadOnlyScope(t *testing.T) {
	if _, err := New(testKey(t), "", "https://www.googleapis.com/auth/cloud-platform"); err == nil {
		t.Error("a scope that writes was asked for")
	}
}
