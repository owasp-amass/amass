// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"strings"
	"time"

	"github.com/miekg/dns"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// sweepNameSlots bounds the addresses looked up at a time for their names.
var sweepNameSlots = make(chan struct{}, 50)

// SubmitSwept is the SweepCallback of the plugins that sweep. An address in
// scope that the session does not have yet is stored and worked on. Any
// other belongs to whoever has the network, so it is not stored: it is only
// asked for its reverse DNS name, and a name in scope is.
func SubmitSwept(e *et.Event, ip *oamnet.IPAddress, src *et.Source) {
	if _, conf := e.Session.Scope().IsAssetInScope(ip, 0); conf == 0 {
		nameSwept(e, ip, src)
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	// an address this session already has is not worked on again
	if entity := SweepNew(ctx, e.Session, ip, src); entity != nil {
		_ = e.Dispatcher.DispatchEvent(&et.Event{
			Name:    ip.Address.String(),
			Entity:  entity,
			Session: e.Session,
		})
	}
}

// nameSwept looks for the names in scope that the reverse DNS of an address
// gives, once in a session and as its background work. An address no one
// can reach from the internet has none.
func nameSwept(e *et.Event, ip *oamnet.IPAddress, src *et.Source) {
	addr := ip.Address.String()
	if reserved, _ := amassnet.IsReservedAddress(addr); reserved || !SweepBudgetFor(e.Session).firstNamed(addr) {
		return
	}

	e.Session.Stats().AddBackground(1)
	go func() {
		defer Guard(e.Session, "sweep: reverse names of an address")
		defer e.Session.Stats().DoneBackground(1)
		sweepNameSlots <- struct{}{}
		defer func() { <-sweepNameSlots }()

		if names := reverseNames(e.Session, addr); len(names) > 0 {
			ProcessFQDNsWithSource(e, StoreFQDNsWithSource(e.Session, names, src, src.Name, src.Name+"-Sweep"), src)
		}
	}()
}

// reverseNames returns the names in scope that addr's PTR records give and
// DNS answers for: the record is the word of whoever has the address, and
// may name a host that is gone.
func reverseNames(sess et.Session, addr string) []string {
	if sess.Done() {
		return nil
	}
	rr, err := PerformQuery(sess.Ctx(), addr, dns.TypePTR)
	if err != nil {
		return nil
	}

	var names []string
	for _, record := range rr {
		ptr, ok := record.(*dns.PTR)
		if !ok {
			continue
		}
		for _, name := range ScrapeSubdomainNames(strings.ToLower(ptr.Ptr)) {
			fqdn := &oamdns.FQDN{Name: name}
			if _, conf := sess.Scope().IsAssetInScope(fqdn, 0); conf == 0 || sess.Scope().IsBlacklisted(fqdn) {
				continue
			}
			if NameExists(sess.Ctx(), name) {
				names = append(names, name)
			}
		}
	}
	return names
}

// firstNamed reports whether the session has not asked for the address's
// name yet, and marks it asked.
func (b *SweepBudget) firstNamed(addr string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.named[addr] {
		return false
	}
	if b.named == nil {
		b.named = map[string]bool{}
	}
	b.named[addr] = true
	return true
}
