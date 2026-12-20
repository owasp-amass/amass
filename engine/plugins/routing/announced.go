// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// PropAnnounced is how many prefixes an autonomous system in scope announces
// now, as RIPEstat's route collectors see it. Only a system announcing at
// most max_announced has them stored, each as
// AutonomousSystem --announces--> Netblock.
const PropAnnounced = "announced_prefixes"

// announcedHandler names the handler that reads an autonomous system's
// announced prefixes.
const announcedHandler = "-AS-Handler"

// announced reads, from RIPEstat, the prefixes an autonomous system in scope
// announces now, stores each as a netblock the system announces, and sends
// each on, so that its route objects and ROAs are read as any netblock's are.
// A system is in scope when the user named it or the scope admitted it as
// the organization's own; the system of a host or an ISP that a name merely
// resolves into is not asked about. A system announcing more than
// max_announced prefixes has only their number stored.
func (r *routingRecords) announced(e *et.Event) error {
	as, ok := e.Entity.Asset.(*oamnet.AutonomousSystem)
	if !ok || as.Number <= 0 {
		return nil
	}
	if match, conf := e.Session.Scope().IsAssetInScope(as, 0); match == nil || conf == 0 {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.AutonomousSystem), string(oam.Netblock), r.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, r.source, since) {
		return nil
	}

	group := slog.Group("plugin", "name", r.name, "handler", r.name+announcedHandler)
	// asked again later when the answer does not come or cannot be read
	data, err := r.statGet(e, "announced-prefixes", url.Values{"resource": {fmt.Sprintf("AS%d", as.Number)}})
	if err != nil {
		e.Session.Log().Debug("announced prefixes not read", "asn", as.Number, "error", err, group)
		return nil
	}
	ans, err := parseAnnounced(data)
	if err != nil {
		e.Session.Log().Warn("announced prefixes not understood", "asn", as.Number, "error", err, group)
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, r.source)

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	support.AddProperty(ctx, e.Session, e.Entity, PropAnnounced, strconv.Itoa(len(ans.prefixes)), r.source)

	stored := 0
	if len(ans.prefixes) <= r.catalog.MaxAnnounced {
		for _, prefix := range ans.prefixes {
			nbent, err := support.CreateAsset(ctx, e.Session, netblockOf(prefix), r.source)
			if err != nil || nbent == nil {
				continue
			}
			if support.Link(ctx, e.Session, e.Entity, "announces", nbent, r.source) == nil {
				continue
			}
			stored++
			_ = e.Dispatcher.DispatchEvent(&et.Event{Name: prefix.String(), Entity: nbent, Session: e.Session})
		}
	}
	e.Session.Log().Info("autonomous system's announced prefixes read", "asn", as.Number,
		"announced", len(ans.prefixes), "stored", stored, "withdrawn", ans.withdrawn, "unreadable", ans.unreadable, group)
	return nil
}

// netblockOf returns the netblock asset of a prefix.
func netblockOf(prefix netip.Prefix) *oamnet.Netblock {
	kind := "IPv4"
	if prefix.Addr().Is6() {
		kind = "IPv6"
	}
	return &oamnet.Netblock{CIDR: prefix, Type: kind}
}

// announcement is RIPEstat's answer about an autonomous system: the prefixes
// it announces now, in order, how many more it announced within the time
// asked about and has since withdrawn, and how many entries named no prefix
// that can be read.
type announcement struct {
	prefixes   []netip.Prefix
	withdrawn  int
	unreadable int
}

// parseAnnounced reads RIPEstat's announced-prefixes answer. The call
// answers for the two weeks before now, so it also lists prefixes the system
// has stopped announcing: a prefix is announced now when one of its
// timelines ends at the answer's latest_time, the newest routing data
// RIPEstat has. An answer without that time says nothing about now, and is
// an error.
func parseAnnounced(data []byte) (announcement, error) {
	var doc struct {
		Data struct {
			Prefixes []struct {
				Prefix    string `json:"prefix"`
				Timelines []struct {
					End string `json:"endtime"`
				} `json:"timelines"`
			} `json:"prefixes"`
			Latest string `json:"latest_time"`
		} `json:"data"`
	}
	var out announcement
	if err := json.Unmarshal(data, &doc); err != nil {
		return out, err
	}
	if doc.Data.Latest == "" {
		return out, errors.New("the answer names no latest_time")
	}

	seen := map[netip.Prefix]bool{}
	for _, p := range doc.Data.Prefixes {
		prefix, err := netip.ParsePrefix(p.Prefix)
		if err != nil {
			out.unreadable++
			continue
		}
		prefix = prefix.Masked()
		now := false
		for _, t := range p.Timelines {
			now = now || t.End == doc.Data.Latest
		}
		switch {
		case !now:
			out.withdrawn++
		case !seen[prefix]:
			seen[prefix] = true
			out.prefixes = append(out.prefixes, prefix)
		}
	}
	slices.SortFunc(out.prefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out, nil
}
