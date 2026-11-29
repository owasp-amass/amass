// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import "testing"

func TestServiceAddress(t *testing.T) {
	for _, tc := range []struct {
		addr  string
		port  int
		proto string
	}{
		{"www.example.com", 443, "tcp"},
		{"192.0.2.1", 8080, "tcp"},
		{"2001:db8::1", 22, "tcp"},
	} {
		addr, proto, port, ok := ServiceAddress(ServiceWithIdentifier(tc.addr, tc.proto, tc.port))
		if !ok || addr != tc.addr || proto != tc.proto || port != tc.port {
			t.Errorf("%s:%d = %q %q %d %v", tc.addr, tc.port, addr, proto, port, ok)
		}
	}
	if _, _, _, ok := ServiceAddress(nil); ok {
		t.Error("a nil service gave an address")
	}
}
