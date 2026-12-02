// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Loopback, private, link-local, multicast and reserved addresses are
// internal in IPv4 and IPv6, however an IPv4 address is carried; addresses
// on the internet are not.
func TestInternalAddress(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1":           true,
		"10.1.2.3":            true,
		"172.16.0.1":          true,
		"192.168.1.1":         true,
		"169.254.169.254":     true,
		"100.64.0.1":          true,
		"0.0.0.0":             true,
		"224.0.0.1":           true,
		"::":                  true,
		"::1":                 true,
		"fe80::1":             true,
		"fd12:3456::1":        true,
		"ff02::1":             true,
		"::ffff:10.0.0.1":     true,
		"64:ff9b::a00:1":      true,
		"198.51.100.7":        false,
		"203.0.113.9":         false,
		"2001:db8::1":         false,
		"64:ff9b::c633:6407":  false,
		"::ffff:198.51.100.7": false,
	} {
		if got := InternalAddress(netip.MustParseAddr(addr)); got != want {
			t.Errorf("InternalAddress(%s) = %v, want %v", addr, got, want)
		}
	}
	if !InternalAddress(netip.Addr{}) {
		t.Error("an invalid address is not internal")
	}
}

// A public dial refuses an internal address, given as an address or reached
// through a name, and the ordinary dial does not.
func TestPublicDialRefusesInternalAddresses(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ctx := context.Background()
	addr := l.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	refused := func(what string, c net.Conn, err error) {
		t.Helper()
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(err, ErrInternalAddress) {
			t.Errorf("%s: %v, want ErrInternalAddress", what, err)
		}
	}
	connected := func(what string, c net.Conn, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: %v", what, err)
			return
		}
		_ = c.Close()
	}

	c, err := NewPublicDialContext(time.Second)(ctx, "tcp", addr)
	refused("a public dial of a loopback address", c, err)
	c, err = NewPublicDialContext(time.Second)(ctx, "tcp", net.JoinHostPort("localhost", port))
	refused("a public dial of a name for loopback", c, err)
	c, err = Route{}.PublicDialContext(time.Second)(ctx, "tcp", addr)
	refused("a route's public dial of a loopback address", c, err)

	c, err = NewDialContext(time.Second)(ctx, "tcp", addr)
	connected("an ordinary dial", c, err)
	c, err = Route{}.DialContext(time.Second)(ctx, "tcp", addr)
	connected("a route's ordinary dial", c, err)
	c, err = NewPublicDialContext(time.Second)(WithInternalDestinations(ctx), "tcp", addr)
	connected("a public dial in a context that allows internal addresses", c, err)

	// through a proxy, an internal address is refused before the proxy is asked
	route, err := ParseRoute("socks5h://127.0.0.1:9", "")
	if err != nil {
		t.Fatal(err)
	}
	c, err = route.PublicDialContext(time.Second)(ctx, "tcp", "10.0.0.1:80")
	refused("a proxied public dial of a private address", c, err)
}
