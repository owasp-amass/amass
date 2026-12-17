// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/openrdap/rdap"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/network"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// netblock is the RDAP query handler for a netblock: it turns the netblock
// into the IPNetRecord its regional registry serves.
type netblock struct {
	name   string
	plugin *rdapPlugin
}

func (nb *netblock) Name() string {
	return nb.name
}

func (nb *netblock) check(e *et.Event) error {
	n, ok := e.Entity.Asset.(*network.Netblock)
	if !ok {
		return errors.New("failed to cast the Netblock asset")
	}

	return nb.plugin.checkRegistration(e, nb.name, oam.IPNetRecord, dbt.ContentFilters{"cidr": n.CIDR.String()},
		func() (*dbt.Entity, any, error) { return nb.query(e, e.Entity) })
}

func (nb *netblock) query(e *et.Event, asset *dbt.Entity) (*dbt.Entity, any, error) {
	_ = support.WaitLimit(e.Session.Ctx(), nb.plugin.rlimit)

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 3*time.Minute)
	defer cancel()

	n := asset.Asset.(*network.Netblock)
	_, ipnet, err := net.ParseCIDR(n.CIDR.String())
	if err != nil {
		return nil, nil, lookupError("the block is not a CIDR", err)
	}
	req := rdap.NewIPNetRequest(ipnet).WithContext(ctx)

	resp, err := nb.plugin.client.Do(req)
	if notFound(err) {
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, lookupError("the registry did not answer", err)
	}

	record, ok := resp.Object.(*rdap.IPNetwork)
	if !ok || record == nil {
		return nil, nil, errors.New("the registry's answer is not an IP network record")
	}
	stored := nb.store(e, record, asset)
	if stored == nil {
		return nil, nil, errors.New("the registry's answer could not be stored (no address range, or the database refused " +
			"it)")
	}
	return stored, record, nil
}

func (nb *netblock) store(e *et.Event, resp *rdap.IPNetwork, asset *dbt.Entity) *dbt.Entity {
	n := asset.Asset.(*network.Netblock)
	// The addresses come from the RDAP server: a missing or malformed one
	// leaves the record unstored rather than panicking the handler.
	start, err := netip.ParseAddr(resp.StartAddress)
	if err != nil {
		return nil
	}
	end, err := netip.ParseAddr(resp.EndAddress)
	if err != nil {
		return nil
	}

	// the record's own range: a registry answers a block with the
	// allocation holding it, often wider, and the record is one asset
	// however many blocks it holds
	cidr := n.CIDR
	if p, ok := rangePrefix(start, end); ok {
		cidr = p
	} else if p, ok := widestPrefix(start, end); ok {
		// a range that is not one prefix (52.96.0.0 to 52.115.255.255,
		// say) is kept as its widest prefix, the same whichever block was
		// asked about: the database stores a record only when its start
		// and end lie inside its CIDR, and a wider CIDR would claim space
		// the allocation does not hold. Every block of the range still
		// links to the record.
		cidr, start, end = p, p.Addr(), lastAddr(p)
	}
	ipnetrec := &oamreg.IPNetRecord{
		CIDR:         cidr,
		Handle:       resp.Handle,
		StartAddress: start,
		EndAddress:   end,
		Type:         n.Type,
		Name:         resp.Name,
		Method:       resp.Type,
		Country:      resp.Country,
		ParentHandle: resp.ParentHandle,
		WhoisServer:  resp.Port43,
		Status:       resp.Status,
	}

	// some registries (KRNIC, say) answer with no dates at all: the record
	// is kept without them, as the registry gave it
	dates := eventDates(resp.Events)
	ipnetrec.CreatedDate = dates.created
	ipnetrec.UpdatedDate = dates.changed

	stored := nb.plugin.storeRecord(e, asset, ipnetrec)
	if feed := geofeedURL(resp); stored != nil && feed != "" {
		// the geofeed the registry names for the network, read by the
		// geofeed collector to check where its addresses are said to be
		ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
		defer cancel()
		support.AddProperty(ctx, e.Session, stored, graph.GeofeedProperty, feed, nb.plugin.source)
	}
	return stored
}

// rangePrefix is the CIDR prefix whose first and last addresses are start
// and end, when the range is one.
func rangePrefix(start, end netip.Addr) (netip.Prefix, bool) {
	if !start.IsValid() || !end.IsValid() || start.Is4() != end.Is4() {
		return netip.Prefix{}, false
	}
	for bits := 0; bits <= start.BitLen(); bits++ {
		p, err := start.Prefix(bits)
		if err != nil || p.Addr() != start {
			continue
		}
		if lastAddr(p) == end {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// widestPrefix is the widest of the fewest prefixes that cover the range
// from start to end, the first of them when two are as wide.
func widestPrefix(start, end netip.Addr) (netip.Prefix, bool) {
	if !start.IsValid() || !end.IsValid() || start.Is4() != end.Is4() || start.Compare(end) > 0 {
		return netip.Prefix{}, false
	}
	var widest netip.Prefix
	for from := start; ; {
		bits := from.BitLen()
		for bits > 0 {
			wider, err := from.Prefix(bits - 1)
			if err != nil || wider.Addr() != from || lastAddr(wider).Compare(end) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(from, bits)
		if !widest.IsValid() || p.Bits() < widest.Bits() {
			widest = p
		}
		last := lastAddr(p)
		if last.Compare(end) >= 0 || !last.Next().IsValid() {
			return widest, true
		}
		from = last.Next()
	}
}

// lastAddr is the last address of a prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	host := p.Addr().BitLen() - p.Bits()
	for i := len(b) - 1; i >= 0 && host > 0; i-- {
		n := min(host, 8)
		b[i] |= byte(1<<n - 1)
		host -= n
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
