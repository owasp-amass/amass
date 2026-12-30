// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package whois

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	whoisclient "github.com/likexian/whois"
	whoisparser "github.com/likexian/whois-parser"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassdb "github.com/owasp-amass/amass/v6/internal/db"
	amassnet "github.com/owasp-amass/amass/v6/internal/net"
	amassdns "github.com/owasp-amass/amass/v6/internal/net/dns"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

type fqdnLookup struct {
	name   string
	plugin *whois
}

func (r *fqdnLookup) Name() string {
	return r.name
}

func (r *fqdnLookup) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to cast the FQDN asset")
	}

	name := strings.ToLower(fqdn.Name)
	// Only a domain registered with a registry has a WHOIS record; a name
	// under a hosting provider's suffix (site.github.io) has none.
	if amassdns.RegistrableDomain(name) != name {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.DomainRecord), r.name)
	if err != nil {
		return err
	}

	var asset *dbt.Entity
	src := r.plugin.source
	var record *whoisparser.WhoisInfo
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, src, since) {
		asset = r.lookup(e, e.Entity, since)
	} else {
		asset, record = r.query(e, fqdn.Name, e.Entity, src)
		support.MarkAssetMonitored(e.Session, e.Entity, src)
	}

	if asset != nil {
		r.process(e, record, e.Entity, asset)
	}
	return nil
}

// lookup returns the registration record a WHOIS answer gave for the name
// within the TTL, so that a later session reads what an earlier one
// stored: the record that the name's registration edge, tagged with the
// plugin's source, leads to. It used to ask for the record's own source
// tag, which storing a record never set, so within the TTL no record was
// found: the registration, and the registrant organization with it, never
// reached a session after the first.
func (r *fqdnLookup) lookup(e *et.Event, fent *dbt.Entity, since time.Time) *dbt.Entity {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	edges, err := e.Session.DB().OutgoingEdges(ctx, fent, since, "registration")
	if err != nil {
		return nil
	}
	for edge, dr := range amassdb.EachEdgeEnd(ctx, e.Session.DB(), edges, false) {
		if !support.Sourced(ctx, e.Session, edge, since, r.plugin.source) {
			continue
		}
		if _, ok := dr.Asset.(*oamreg.DomainRecord); ok {
			return dr
		}
	}
	return nil
}

func (r *fqdnLookup) query(e *et.Event, name string, fent *dbt.Entity, src *et.Source) (*dbt.Entity, *whoisparser.WhoisInfo) {
	_ = support.WaitLimit(e.Session.Ctx(), r.plugin.rlimit)

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	var resp string
	ch := make(chan string, 1)
	go func() {
		defer support.Guard(e.Session, "WHOIS: asking for a record", func() { ch <- "" })
		r.whoisRoutine(e.Session, name, ch)
	}()

	select {
	case <-ctx.Done():
		e.Session.Log().Error("failed to acquire the WHOIS record", "name", name, "error", ctx.Err(),
			slog.Group("plugin", "name", r.plugin.name, "handler", r.name))
		return nil, nil
	case resp = <-ch:
	}
	if resp == "" {
		// whoisRoutine logged why
		return nil, nil
	}

	return r.store(e, resp, fent, src)
}

// maxAnswerBytes bounds what is read of one WHOIS server's answer; a record
// is a few kilobytes.
const maxAnswerBytes = 1 << 20

// whoisRoutine asks the registry's WHOIS server for the record and then the
// server that answer refers to. The referral is text in the answer, so the
// client's connections go through amassnet.WhoisDialer: WHOIS ports only,
// never an internal address, each answer bounded.
func (r *fqdnLookup) whoisRoutine(sess et.Session, name string, ch chan string) {
	client := whoisclient.NewClient().SetDialer(amassnet.WhoisDialer{
		Ctx: sess.Ctx(), Timeout: 10 * time.Second, MaxBytes: maxAnswerBytes})
	resp, err := client.Whois(name)
	if err != nil {
		resp = ""
		sess.Log().Error("failed to acquire the WHOIS record", "name", name, "error", err,
			slog.Group("plugin", "name", r.plugin.name, "handler", r.name))
	}
	ch <- resp
}

func (r *fqdnLookup) store(e *et.Event, resp string, fent *dbt.Entity, src *et.Source) (*dbt.Entity, *whoisparser.WhoisInfo) {
	fqdn := fent.Asset.(*oamdns.FQDN)

	info, err := whoisparser.Parse(resp)
	if err == nil && info.Domain == nil {
		err = errors.New("the record names no domain")
	}
	if err == nil && !strings.EqualFold(info.Domain.Domain, fqdn.Name) {
		err = fmt.Errorf("the record is for %s", info.Domain.Domain)
	}
	if err != nil {
		e.Session.Log().Error("failed to parse the WHOIS record", "name", fqdn.Name, "error", err,
			slog.Group("plugin", "name", r.plugin.name, "handler", r.name))
		return nil, nil
	}

	dr := &oamreg.DomainRecord{
		Raw:            resp,
		ID:             info.Domain.ID,
		Domain:         strings.ToLower(info.Domain.Domain),
		Punycode:       info.Domain.Punycode,
		Name:           info.Domain.Name,
		Extension:      info.Domain.Extension,
		WhoisServer:    strings.ToLower(info.Domain.WhoisServer),
		CreatedDate:    info.Domain.CreatedDate,
		UpdatedDate:    info.Domain.UpdatedDate,
		ExpirationDate: info.Domain.ExpirationDate,
		DNSSEC:         info.Domain.DNSSec,
	}

	dr.Status = append(dr.Status, info.Domain.Status...)
	if tstr := support.TimeToJSONString(info.Domain.CreatedDateInTime); tstr != "" {
		dr.CreatedDate = tstr
	}
	if tstr := support.TimeToJSONString(info.Domain.UpdatedDateInTime); tstr != "" {
		dr.UpdatedDate = tstr
	}
	if tstr := support.TimeToJSONString(info.Domain.ExpirationDateInTime); tstr != "" {
		dr.ExpirationDate = tstr
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	autasset, err := support.CreateAsset(ctx, e.Session, dr, src)
	if err == nil && autasset != nil {
		if _, err := support.Relate(ctx, e.Session, fent, &general.SimpleRelation{Name: "registration"}, autasset, src); err == nil {
			e.Session.Log().Info("acquired the WHOIS record", "name", fqdn.Name,
				slog.Group("plugin", "name", r.plugin.name, "handler", r.name))
		}
	}

	return autasset, &info
}

func (r *fqdnLookup) process(e *et.Event, record *whoisparser.WhoisInfo, fqdn, dr *dbt.Entity) {
	d := dr.Asset.(*oamreg.DomainRecord)

	name := d.Domain + " WHOIS domain record"
	_ = e.Dispatcher.DispatchEvent((&et.Event{
		Name:    name,
		Meta:    record,
		Entity:  dr,
		Session: e.Session,
	}))

	fname := fqdn.Asset.(*oamdns.FQDN)
	e.Session.Log().Info("relationship discovered", "from", fname.Name, "relation",
		"registration", "to", name, slog.Group("plugin", "name", r.plugin.name, "handler", r.name))
}
