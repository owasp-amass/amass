// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ssh_probes

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	"github.com/owasp-amass/open-asset-model/network"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
)

// testProbing returns the plugin with its probes sent to addr, whatever
// address they are for, counting the dials, and its summary counts kept
// for the test.
func testProbing(addr string) (*sshProbing, *atomic.Int32, func() [outcomeCount]int) {
	sp := NewSSHProbing().(*sshProbing)
	sp.log = slog.New(slog.NewTextHandler(io.Discard, nil))

	var dials atomic.Int32
	sp.dial = func(time.Duration) amassnet.DialContext {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			dials.Add(1)
			return plainDial(ctx, network, addr)
		}
	}

	var mu sync.Mutex
	var counts [outcomeCount]int
	sp.summary = support.NewTallies(int(outcomeCount), func() *slog.Logger { return sp.log },
		func(c []int) (string, []any) {
			mu.Lock()
			defer mu.Unlock()
			for i := range c {
				counts[i] += c[i]
			}
			return "summary", nil
		})
	return sp, &dials, func() [outcomeCount]int {
		sp.summary.FlushAll()
		mu.Lock()
		defer mu.Unlock()
		return counts
	}
}

func addressEvent(t *testing.T, sess *plugintest.Session, addr string) *et.Event {
	t.Helper()
	ip := &network.IPAddress{Address: netip.MustParseAddr(addr), Type: "IPv4"}
	return &et.Event{Name: addr, Entity: sess.Asset(t, ip), Session: sess, Dispatcher: &plugintest.Dispatcher{}}
}

// A probe that completes the key exchange stores the SSH service with its
// banner and host keys, and never tries to authenticate.
func TestProbeRecordsTheHostKeys(t *testing.T) {
	addr, _, attempts := sshServer(t)
	sp, dials, _ := testProbing(addr)
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Config().Active = true
	e := addressEvent(t, sess, "192.0.2.10")

	f, o := sp.probe(e, e.Entity, e.Entity.Asset.(*network.IPAddress), 22)
	if o != outcomeRecorded || f == nil {
		t.Fatalf("outcome = %s, finding %v", outcomeKeys[o], f)
	}
	serv, ok := f.To.Asset.(*oamplat.Service)
	if !ok || serv.Type != "ssh" || !strings.HasPrefix(serv.Output, "SSH-2.0-") {
		t.Errorf("the stored service = %+v", f.To.Asset)
	}
	// one connection for each host key algorithm, to collect every key
	if n := int(dials.Load()); n != len(hostKeyAlgorithms) {
		t.Errorf("%d dials for one probe, want %d", n, len(hostKeyAlgorithms))
	}
	if n := attempts.Load(); n != 0 {
		t.Errorf("the probe made %d authentication attempts", n)
	}
}

// A port with nothing listening gives no finding.
func TestProbeOfAClosedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	sp, _, _ := testProbing(addr)
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Config().Active = true
	e := addressEvent(t, sess, "192.0.2.11")
	if f, o := sp.probe(e, e.Entity, e.Entity.Asset.(*network.IPAddress), 22); f != nil || o != outcomeNoAnswer {
		t.Errorf("a closed port gave %s, finding %v", outcomeKeys[o], f)
	}
}

// The handler sends nothing in passive mode, to a reserved address, or to
// an address it probed within the TTL, and counts each in the summary.
func TestCheckSendsNothingWhenItShouldNot(t *testing.T) {
	addr, _, _ := sshServer(t)
	sp, dials, counts := testProbing(addr)

	passive := plugintest.NewSession(t)
	passive.TTL(60)
	if err := sp.check(addressEvent(t, passive, "192.0.2.12")); err != nil {
		t.Fatal(err)
	}

	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Config().Active = true
	if err := sp.check(addressEvent(t, sess, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	probed := addressEvent(t, sess, "203.0.113.13")
	support.MarkAssetMonitored(sess, probed.Entity, sp.source)
	if err := sp.check(probed); err != nil {
		t.Fatal(err)
	}

	if n := dials.Load(); n != 0 {
		t.Errorf("%d probes were sent", n)
	}
	got := counts()
	for _, o := range []outcome{outcomePassive, outcomeReserved, outcomeAlreadyProbed} {
		if got[o] != 1 {
			t.Errorf("%s counted %d times, want 1", outcomeKeys[o], got[o])
		}
	}
}
