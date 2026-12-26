// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
)

// MaxPort is the highest port number.
const MaxPort = math.MaxUint16

// CheckPort returns an error unless port is one a service can listen on.
func CheckPort(port int) error {
	if port < 1 || port > MaxPort {
		return fmt.Errorf("%d is not a port from 1 to %d", port, MaxPort)
	}
	return nil
}

// ParsePorts reads a port, such as 443, or a range of ports, such as
// 8000-8100.
func ParsePorts(s string) ([]int, error) {
	first, last, ranged := strings.Cut(s, "-")
	if !ranged {
		last = first
	}
	var ends [2]int
	for i, end := range []string{first, last} {
		p, err := strconv.Atoi(strings.TrimSpace(end))
		if err == nil {
			err = CheckPort(p)
		}
		if err != nil {
			return nil, fmt.Errorf("%q is not a port or a range of ports from 1 to %d", s, MaxPort)
		}
		ends[i] = p
	}
	if ends[0] > ends[1] {
		return nil, fmt.Errorf("the port range %q ends before it starts", s)
	}

	ports := make([]int, 0, ends[1]-ends[0]+1)
	for p := ends[0]; p <= ends[1]; p++ {
		ports = append(ports, p)
	}
	return ports, nil
}

// CheckASN returns an error unless asn is the number an autonomous system
// can have.
func CheckASN(asn int) error {
	if asn < 1 || uint64(asn) > math.MaxUint32 {
		return fmt.Errorf("%d is not an AS number from 1 to %d", asn, uint32(math.MaxUint32))
	}
	return nil
}

// ParseASN reads the number of an autonomous system, with or without AS in
// front.
func ParseASN(s string) (int, error) {
	digits := strings.TrimSpace(s)
	if len(digits) > 2 && strings.EqualFold(digits[:2], "AS") {
		digits = digits[2:]
	}
	asn, err := strconv.Atoi(digits)
	if err != nil {
		return 0, fmt.Errorf("%q is not an AS number", s)
	}
	return asn, CheckASN(asn)
}

// ParseIPs reads an IP address or a range of addresses, whose end is an
// address or the last number of one: 192.0.2.1-192.0.2.9 or 192.0.2.1-9.
func ParseIPs(s string) ([]net.IP, error) {
	first, last, ranged := strings.Cut(s, "-")
	start := net.ParseIP(first)
	if start == nil {
		return nil, fmt.Errorf("%q is not a valid IP address or range", s)
	}
	if !ranged {
		return []net.IP{start}, nil
	}

	end := net.ParseIP(last)
	if n, err := strconv.ParseUint(last, 10, 8); end == nil && err == nil {
		end = slices.Clone(start)
		end[len(end)-1] = byte(n)
	}
	ips := RangeHosts(start, end)
	if len(ips) == 0 {
		return nil, fmt.Errorf("%q is not a valid range of IP addresses", s)
	}
	return ips, nil
}
