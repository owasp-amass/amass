// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	amassnet "github.com/owasp-amass/amass/v6/internal/net"
)

// The Bulk client waits minutes for a slow index to start answering, where the
// General client gives up after seconds; both are paced.
func TestBulkClientWaitsForSlowIndexes(t *testing.T) {
	c, err := NewClients(2*time.Second, amassnet.LocalAddrs{}, amassnet.Route{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()

	if c.Bulk == nil || bulkTimeout < 4*time.Minute || c.bulkTr.ResponseHeaderTimeout < 2*time.Minute {
		t.Fatalf("bulk client %+v, header timeout %v", c.Bulk, c.bulkTr.ResponseHeaderTimeout)
	}
	// the paced clients' time starts after their wait for a source's turn,
	// in the pacer, not in a client Timeout that would count the wait
	for name, client := range map[string]*http.Client{"General": c.General, "Bulk": c.Bulk} {
		if client.Timeout != 0 {
			t.Errorf("the %s client's Timeout %v counts the wait for a source's turn", name, client.Timeout)
		}
	}
	if c.genTr.ResponseHeaderTimeout >= c.bulkTr.ResponseHeaderTimeout {
		t.Error("the General client should not wait as long as the Bulk client")
	}
	if c.Bulk.Transport == c.bulkTr {
		t.Error("the Bulk client is not paced")
	}
}

// A session's clients send from its local address whatever context a request
// carries, since a plugin's request context need not come from the session.
func TestBoundDialUsesTheSessionAddress(t *testing.T) {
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

	// 192.0.2.0/24 is reserved for documentation, so no interface has it
	nowhere := amassnet.LocalAddrs{V4: netip.MustParseAddr("192.0.2.1")}
	// the listener is on loopback, which a session's clients otherwise refuse
	other := amassnet.WithInternalDestinations(amassnet.WithLocalAddrs(context.Background(), nowhere))

	c, err := boundDial(time.Second, amassnet.LocalAddrs{V4: netip.MustParseAddr("127.0.0.1")})(other, "tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("the bound dial did not use the session address: %v", err)
	}
	_ = c.Close()

	if c, err := boundDial(time.Second, amassnet.LocalAddrs{})(other, "tcp", l.Addr().String()); err == nil {
		_ = c.Close()
		t.Error("without a session address, the context's address was not used")
	}
}

// Through a proxy route the Probe client's waits are longer, and it does not
// use a proxy from the environment besides the route.
func TestProbeClientTakesTheActiveRoute(t *testing.T) {
	route, err := amassnet.ParseRoute("socks5h://127.0.0.1:9050", "")
	if err != nil {
		t.Fatal(err)
	}

	c, err := NewClients(2*time.Second, amassnet.LocalAddrs{}, route, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()

	if c.probTr.Proxy != nil {
		t.Error("the Probe client uses an environment proxy besides the active route")
	}
	limit := c.Probe.Transport.(interface{ Limit() time.Duration }).Limit()
	if c.probTr.ResponseHeaderTimeout != 24*time.Second || limit != 90*time.Second || c.Probe.Timeout != 0 {
		t.Errorf("Probe timeouts = %v, %v, client %v; want them three times as long, in the gate",
			c.probTr.ResponseHeaderTimeout, limit, c.Probe.Timeout)
	}
	if c.genTr.Proxy == nil {
		t.Error("the General client lost the environment proxy")
	}
}

// The probe client keeps no connection for reuse, so a long sweep leaves no
// record of each host:port it waited on behind in the transport.
func TestProbeClientKeepsNoConnections(t *testing.T) {
	c, err := NewClients(2*time.Second, amassnet.LocalAddrs{}, amassnet.Route{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()

	if !c.probTr.DisableKeepAlives {
		t.Error("the probe client keeps connections for reuse")
	}
}
