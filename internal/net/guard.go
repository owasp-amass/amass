// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Collection traffic goes where collected data says: a name's addresses, a
// redirect's Location, a link on a page. Whoever writes that data can point
// it at the engine's own network (loopback, a private range, a cloud
// provider's metadata address), so the connections made for collection
// refuse those addresses. The check is on the address a connection is about
// to be made to, after any name was resolved, so a name that resolves
// differently the second time gains nothing.

// ErrInternalAddress is the error for a connection that collection traffic
// would have made to an address inside the engine's own network.
var ErrInternalAddress = errors.New("refused to connect to an internal address")

// nat64 is the prefix whose IPv6 addresses carry an IPv4 address (RFC 6052).
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// InternalAddress reports whether addr is one collection traffic never
// connects to: unspecified, loopback, private, link-local, multicast or
// otherwise reserved (ReservedCIDRs), in IPv4 or IPv6, including an IPv4
// address carried in an IPv4-mapped or NAT64 IPv6 address. An invalid
// address is internal.
func InternalAddress(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}

	addr = addr.Unmap()
	if addr.Is6() && nat64.Contains(addr) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsMulticast() {
		return true
	}
	if addr.Is4() {
		reserved, _ := IsReservedAddress(addr.String())
		return reserved
	}
	return false
}

type internalDestinationsKey struct{}

// WithInternalDestinations returns a context whose connections may reach
// internal addresses. It exists for tests, which serve from loopback;
// nothing that acts on collected data may use it.
func WithInternalDestinations(ctx context.Context) context.Context {
	return context.WithValue(ctx, internalDestinationsKey{}, true)
}

func internalDestinations(ctx context.Context) bool {
	allowed, _ := ctx.Value(internalDestinationsKey{}).(bool)
	return allowed
}

// refuseInternal is a net.Dialer's ControlContext: it is given the address a
// connection is about to be made to.
func refuseInternal(ctx context.Context, _, address string, _ syscall.RawConn) error {
	if internalDestinations(ctx) {
		return nil
	}

	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInternalAddress, address)
	}
	return refuseInternalAddr(ap.Addr())
}

func refuseInternalAddr(addr netip.Addr) error {
	if InternalAddress(addr) {
		return fmt.Errorf("%w: %s", ErrInternalAddress, addr)
	}
	return nil
}

// NewPublicProxyDialContext is NewPublicDialContext for an HTTP transport
// that takes its proxy from the environment (http.ProxyFromEnvironment). A
// proxy the environment names is the operator's, wherever it is, so it is
// dialed as NewDialContext dials; it then makes the connections that go
// through it, and decides what they may reach.
func NewPublicProxyDialContext(timeout time.Duration) DialContext {
	public, plain := NewPublicDialContext(timeout), NewDialContext(timeout)

	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if envProxies()[address] {
			return plain(ctx, network, address)
		}
		return public(ctx, network, address)
	}
}

// envProxies are the proxies http.ProxyFromEnvironment uses, as the
// host:port a transport dials them by. Like that function, it reads the
// environment once.
var envProxies = sync.OnceValue(func() map[string]bool {
	ports := map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}
	out := map[string]bool{}
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" {
			continue
		}
		if !strings.Contains(v, "://") {
			v = "http://" + v
		}
		u, err := url.Parse(v)
		if err != nil || u.Hostname() == "" {
			continue
		}
		port := u.Port()
		if port == "" {
			port = ports[strings.ToLower(u.Scheme)]
		}
		out[net.JoinHostPort(u.Hostname(), port)] = true
	}
	return out
})
