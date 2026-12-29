// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"fmt"
	"math"
	"strconv"
	"testing"
)

func TestParsePorts(t *testing.T) {
	for in, want := range map[string]string{
		"443": "[443]", " 80 ": "[80]", "8000-8002": "[8000 8001 8002]", "80 - 81": "[80 81]", "7-7": "[7]", "65535": "[65535]",
		"": "", "web": "", "0": "", "-5": "", "65536": "", "90-80": "", "80-": "", "1-2-3": "", "80-90000000": "",
	} {
		got, err := ParsePorts(in)
		if (err != nil) != (want == "") || (want != "" && fmt.Sprint(got) != want) {
			t.Errorf("ParsePorts(%q) = %v, %v; want %q", in, got, err, want)
		}
	}
}

func TestParseASN(t *testing.T) {
	for in, want := range map[string]int64{
		"64496": 64496, "AS64496": 64496, " as64511 ": 64511, "4294967295": 4294967295,
		"": 0, "AS": 0, "ASABC": 0, "0": 0, "-64496": 0, "AS-64496": 0, "4294967296": 0, "99999999999999999999": 0,
	} {
		// where an int is 32 bits it holds no AS number above its range
		if strconv.IntSize == 32 && want > math.MaxInt32 {
			want = 0
		}
		got, err := ParseASN(in)
		if (err != nil) != (want == 0) || (want != 0 && int64(got) != want) {
			t.Errorf("ParseASN(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
}

func TestParseIPs(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":           "[192.0.2.1]",
		"2001:db8::1":         "[2001:db8::1]",
		"192.0.2.1-3":         "[192.0.2.1 192.0.2.2 192.0.2.3]",
		"192.0.2.9-192.0.2.9": "[192.0.2.9]",
		"192.0.2.254-192.0.3.1": "[192.0.2.254 192.0.2.255 192.0.3.0 " +
			"192.0.3.1]",
		"": "", "host": "", "host-5": "", "192.0.2.1-": "", "192.0.2.1-256": "", "192.0.2.1--1": "", "192.0.2.9-3": "",
		"192.0.2.255-192.0.2.260": "", "192.0.2.1-2-3": "",
	} {
		got, err := ParseIPs(in)
		if (err != nil) != (want == "") || (want != "" && fmt.Sprint(got) != want) {
			t.Errorf("ParseIPs(%q) = %v, %v; want %q", in, got, err, want)
		}
	}
}
