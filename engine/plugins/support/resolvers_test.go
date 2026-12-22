// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/sessions"
)

func TestResolversForContextUsesConfiguredResolvers(t *testing.T) {
	defaultPool, defaultDet := resolversForContext(context.Background())
	if defaultPool != trusted || defaultDet != detector {
		t.Fatalf("expected default trusted pool and detector for plain context")
	}

	ctx1 := sessions.WithDNSResolvers(context.Background(), []string{"127.0.0.1:5353", "127.0.0.2:5353"})
	ctx2 := sessions.WithDNSResolvers(context.Background(), []string{"127.0.0.2:5353", "127.0.0.1:5353"})

	p1, d1 := resolversForContext(ctx1)
	if p1 == nil || d1 == nil {
		t.Fatalf("expected non-nil custom pool and detector")
	}
	if p1 == trusted || d1 == detector {
		t.Fatalf("expected custom pool and detector distinct from default baseline")
	}

	p2, d2 := resolversForContext(ctx2)
	if p1 != p2 || d1 != d2 {
		t.Fatalf("expected equivalent resolver sets to reuse cached pool and detector")
	}
}

func TestPerformQueryUsesSessionConfiguredResolver(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}

	var hits atomic.Int32
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Name == "app.internal.test." && r.Question[0].Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name:   "app.internal.test.",
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				A: net.ParseIP("10.20.30.40").To4(),
			})
		} else {
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})

	srv := &dns.Server{PacketConn: pc, Handler: mux}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	defer func() { _ = srv.Shutdown() }()

	ctx, cancel := context.WithTimeout(sessions.WithDNSResolvers(context.Background(), []string{pc.LocalAddr().String()}), 5*time.Second)
	defer cancel()

	rrs, err := PerformQuery(ctx, "app.internal.test", dns.TypeA)
	if err != nil {
		t.Fatalf("PerformQuery() failed: %v", err)
	}
	if hits.Load() == 0 {
		t.Fatalf("expected session DNS server to receive queries")
	}
	if len(rrs) != 1 {
		t.Fatalf("got %d answers, want 1", len(rrs))
	}
	a, ok := rrs[0].(*dns.A)
	if !ok || a.A.String() != "10.20.30.40" {
		t.Fatalf("got answer %v, want A 10.20.30.40", rrs[0])
	}
}
