// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/ai"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/registrant"
	"github.com/owasp-amass/amass/v5/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

type horizPlugin struct {
	name             string
	log              *slog.Logger
	horfqdn          *horfqdn
	horaddr          *horaddr
	horOrg           *horOrg
	horStreetAddress *horStreetAddress
	horRegRec        *horRegRec
	horTlsCert       *horTlsCert
	source           *et.Source
	// lookup resolves environment variables for the AI-attribution journal
	// configuration; overridable in tests.
	lookup func(string) (string, bool)
	mu     sync.Mutex
	// scorers caches the trained horizontal model by review journal (nil
	// when none is trained), with when it was loaded.
	scorers map[*review.Journal]scorerEntry
	// evals paces the scored expansion of each organization in each
	// session (evaluate): no two runs closer than evalGap, and one more
	// after each of reevals.
	evals   map[string]*evaluation
	evalGap time.Duration
	reevals []time.Duration
	// watching are the sessions whose end the plugin waits for, to score
	// their organizations a last time, and drainCheck how often it looks
	// (watchDrain); zero turns the last pass off.
	watching   map[string]bool
	drainCheck time.Duration
	// examined is the organization each candidate of a session is examined
	// for (examinedFor), by session and domain
	examined map[string]*dbt.Entity
	// unlisten ends the plugin's hearing of what collectors store about
	// organizations (support.OnOrgEvidence)
	unlisten func()
}

// scorerEntry is a loaded horizontal model and when it was loaded.
type scorerEntry struct {
	model *ai.HorizontalModel
	at    time.Time
}

func NewHorizontals() et.Plugin {
	return &horizPlugin{
		name: "Horizontals",
		source: &et.Source{
			Name:       "Horizontals",
			Confidence: 75,
		},
		lookup:     os.LookupEnv,
		scorers:    make(map[*review.Journal]scorerEntry),
		evals:      make(map[string]*evaluation),
		evalGap:    defaultEvalGap,
		reevals:    defaultReevals,
		watching:   make(map[string]bool),
		drainCheck: defaultDrainCheck,
		examined:   make(map[string]*dbt.Entity),
	}
}

func (h *horizPlugin) Name() string {
	return h.name
}

func (h *horizPlugin) Start(r et.Registry) error {
	h.log = r.Log().WithGroup("plugin").With("name", h.name)

	h.horfqdn = &horfqdn{
		name:   h.name + "-FQDN-Handler",
		plugin: h,
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       h,
		Name:         h.horfqdn.name,
		Position:     10,
		Exclusive:    true,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     h.horfqdn.check,
	}); err != nil {
		return err
	}

	h.horaddr = &horaddr{
		name:   h.name + "-IPAddress-Handler",
		plugin: h,
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       h,
		Name:         h.horaddr.name,
		Position:     10,
		Exclusive:    true,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.IPAddress)},
		EventType:    oam.IPAddress,
		Callback:     h.horaddr.check,
	}); err != nil {
		return err
	}

	h.horOrg = &horOrg{
		name:   h.name + "-Organization-Handler",
		plugin: h,
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       h,
		Name:         h.horOrg.name,
		Position:     10,
		Exclusive:    true,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.Organization)},
		EventType:    oam.Organization,
		Callback:     h.horOrg.check,
	}); err != nil {
		return err
	}

	h.horStreetAddress = &horStreetAddress{
		name:   h.name + "-StreetAddress-Handler",
		plugin: h,
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       h,
		Name:         h.horStreetAddress.name,
		Position:     10,
		Exclusive:    true,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.StreetAddress)},
		EventType:    oam.StreetAddress,
		Callback:     h.horStreetAddress.check,
	}); err != nil {
		return err
	}

	h.horRegRec = &horRegRec{
		name:   h.name + "-Registration-Record-Handler",
		plugin: h,
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       h,
		Name:         h.horRegRec.name,
		Position:     10,
		Exclusive:    true,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.AutnumRecord)},
		EventType:    oam.AutnumRecord,
		Callback:     h.horRegRec.check,
	}); err != nil {
		return err
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       h,
		Name:         h.horRegRec.name,
		Position:     10,
		Exclusive:    true,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.DomainRecord)},
		EventType:    oam.DomainRecord,
		// it reads what is stored about the record, and so also runs on
		// the record of a candidate being examined: a registration that
		// names the organization is scored as soon as it is stored
		Examines: true,
		Callback: h.horRegRec.check,
	}); err != nil {
		return err
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       h,
		Name:         h.horRegRec.name,
		Position:     10,
		Exclusive:    true,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.IPNetRecord)},
		EventType:    oam.IPNetRecord,
		Callback:     h.horRegRec.check,
	}); err != nil {
		return err
	}

	h.horTlsCert = &horTlsCert{
		name:   h.name + "-TLS-Certificate-Handler",
		plugin: h,
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       h,
		Name:         h.horTlsCert.name,
		Position:     10,
		Exclusive:    true,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.TLSCertificate)},
		EventType:    oam.TLSCertificate,
		Callback:     h.horTlsCert.check,
	}); err != nil {
		return err
	}

	// a collector that stored something about an organization says so
	h.unlisten = support.OnOrgEvidence(h.evidenceStored)

	h.log.Info("Plugin started")
	return nil
}

func (h *horizPlugin) Stop() {
	if h.unlisten != nil {
		h.unlisten()
	}
	h.log.Info("Plugin stopped")
}

func (h *horizPlugin) submitIPAddress(e *et.Event, asset *oamnet.IPAddress, src *et.Source) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	// ensure we do not work on an IP address that was processed previously
	_, err := e.Session.DB().FindEntitiesByContent(ctx, oam.IPAddress, e.Session.StartTime(), 1, dbt.ContentFilters{
		"address": asset.Address.String(),
	})
	if err == nil {
		return
	}

	addr, err := support.CreateAsset(ctx, e.Session, asset, src)
	if err == nil && addr != nil {
		_ = e.Dispatcher.DispatchEvent(&et.Event{
			Name:    addr.Asset.Key(),
			Entity:  addr,
			Session: e.Session,
		})
	}
}

func (h *horizPlugin) getContactRecord(sess et.Session, ent *dbt.Entity, label string) (*dbt.Entity, error) {
	since, err := support.TTLStartTime(sess.Config(),
		string(ent.Asset.AssetType()), string(oam.ContactRecord), h.name)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, ent, since, label)
	if err != nil || len(edges) == 0 {
		return nil, errors.New("failed to obtain the contact record")
	}

	to, err := sess.DB().FindEntityById(ctx, edges[0].ToEntity.ID)
	if err != nil {
		return nil, err
	}

	if _, valid := to.Asset.(*oamcon.ContactRecord); valid {
		return to, nil
	}
	return nil, errors.New("failed to cast the ContactRecord entity")
}

func (h *horizPlugin) lookupContactRecordOrgsAndStreetAddresses(sess et.Session, cr *dbt.Entity) ([]*dbt.Entity, []*dbt.Entity) {
	var orgents []*dbt.Entity

	if ents, err := h.getContactRecordOrganizations(sess, cr); err == nil && len(ents) > 0 {
		for _, ent := range ents {
			if _, valid := ent.Asset.(*oamorg.Organization); valid {
				orgents = append(orgents, ent)
			}
		}
	}

	set := stringset.New()
	defer set.Close()

	var locents []*dbt.Entity
	for _, o := range orgents {
		if ents, err := h.getOrganizationStreetAddresses(sess, o); err == nil && len(ents) > 0 {
			for _, ent := range ents {
				if set.Has(ent.ID) {
					continue
				}
				if _, valid := ent.Asset.(*oamcon.StreetAddress); valid {
					set.Insert(ent.ID)
					locents = append(locents, ent)
				}
			}
		}
	}

	if ents, err := h.getContactRecordStreetAddresses(sess, cr); err == nil && len(ents) > 0 {
		for _, ent := range ents {
			if set.Has(ent.ID) {
				continue
			}
			if _, valid := ent.Asset.(*oamcon.StreetAddress); valid {
				set.Insert(ent.ID)
				locents = append(locents, ent)
			}
		}
	}

	return orgents, locents
}

func (h *horizPlugin) getContactRecordOrganizations(sess et.Session, cr *dbt.Entity) ([]*dbt.Entity, error) {
	since, err := support.TTLStartTime(sess.Config(),
		string(oam.ContactRecord), string(oam.Organization), h.name)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 5*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, cr, since, "organization")
	if err != nil || len(edges) == 0 {
		return nil, errors.New("zero organizations found")
	}

	seconds := 5 * len(edges)
	octx, cancel := context.WithTimeout(sess.Ctx(), time.Duration(seconds)*time.Second)
	defer cancel()

	var results []*dbt.Entity
	for _, to := range amassdb.EachEdgeEnd(octx, sess.DB(), edges, false) {
		if _, valid := to.Asset.(*oamorg.Organization); valid {
			// A WHOIS privacy / registrar proxy (e.g. "Domains By Proxy, LLC")
			// is the registrant of record for thousands of unrelated domains;
			// using it as a correlation anchor would pull every one of them into
			// scope. Never let it anchor horizontal expansion (principle 8,
			// horizontal-domain-correlation-spec.md).
			if h.isPrivacyProxyOrg(to) {
				sess.Log().Debug("ignoring privacy-proxy registrant organization for horizontal correlation",
					slog.String("organization", to.Asset.Key()))
				continue
			}
			results = append(results, to)
		}
	}

	if len(results) == 0 {
		return nil, errors.New("failed to extract the organization")
	}
	return results, nil
}

// isPrivacyProxyOrg reports whether an Organization entity is a WHOIS privacy /
// registrar proxy or a redaction placeholder. Such an organization is shared by
// many unrelated registrants, so it must never anchor horizontal scope
// expansion nor be added to scope itself.
func (h *horizPlugin) isPrivacyProxyOrg(ent *dbt.Entity) bool {
	if ent == nil {
		return false
	}
	o, ok := ent.Asset.(*oamorg.Organization)
	if !ok {
		return false
	}
	return registrant.IsPrivacyProxyName(o.Name)
}

func (h *horizPlugin) getContactRecordStreetAddresses(sess et.Session, cr *dbt.Entity) ([]*dbt.Entity, error) {
	since, err := support.TTLStartTime(sess.Config(),
		string(oam.ContactRecord), string(oam.StreetAddress), h.name)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 5*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, cr, since, "street_address")
	if err != nil || len(edges) == 0 {
		return nil, errors.New("zero locations found")
	}

	seconds := 5 * len(edges)
	lctx, cancel := context.WithTimeout(sess.Ctx(), time.Duration(seconds)*time.Second)
	defer cancel()

	var results []*dbt.Entity
	for _, to := range amassdb.EachEdgeEnd(lctx, sess.DB(), edges, false) {
		if _, valid := to.Asset.(*oamcon.StreetAddress); valid {
			results = append(results, to)
		}
	}

	if len(results) == 0 {
		return nil, errors.New("failed to extract the locations")
	}
	return results, nil
}

func (h *horizPlugin) getOrganizationStreetAddresses(sess et.Session, o *dbt.Entity) ([]*dbt.Entity, error) {
	since, err := support.TTLStartTime(sess.Config(),
		string(oam.Organization), string(oam.StreetAddress), h.name)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 5*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, o, since, "hq_address", "street_address")
	if err != nil || len(edges) == 0 {
		return nil, errors.New("zero locations found")
	}

	seconds := 5 * len(edges)
	lctx, cancel := context.WithTimeout(sess.Ctx(), time.Duration(seconds)*time.Second)
	defer cancel()

	var results []*dbt.Entity
	for _, to := range amassdb.EachEdgeEnd(lctx, sess.DB(), edges, false) {
		if _, valid := to.Asset.(*oamcon.StreetAddress); valid {
			results = append(results, to)
		}
	}

	if len(results) == 0 {
		return nil, errors.New("failed to extract the locations")
	}
	return results, nil
}

func (h *horizPlugin) confidence(sess et.Session, atype oam.AssetType) int {
	tstr := string(atype)

	if matches, err := sess.Config().CheckTransformations(tstr, tstr); err == nil && matches != nil {
		if conf := matches.Confidence(h.name); conf > 0 {
			return config.MatchConfidence(conf)
		}
		if conf := matches.Confidence(tstr); conf > 0 {
			return config.MatchConfidence(conf)
		}
	}

	return -1
}

func (h *horizPlugin) isEntityInScope(sess et.Session, ent *dbt.Entity) bool {
	econf := h.confidence(sess, ent.Asset.AssetType())
	if econf <= 0 {
		return false
	}

	if _, conf := sess.Scope().IsAssetInScope(ent.Asset, econf); conf >= econf {
		return true
	}
	return false
}

// admit asks the session's scope to admit ent on the evidence, reached through
// this plugin.
func (h *horizPlugin) admit(sess et.Session, ent *dbt.Entity, conf int,
	ev ...et.AdmissionEvidence) (*et.AdmissionDecision, error) {
	return sess.Scope().Admit(&et.AdmissionRequest{Entity: ent, Via: h.name, Evidence: ev, Confidence: conf,
		Source: h.source})
}

// widen asks the scope to admit ent on the evidence and reports whether it was
// newly admitted: false when it was in scope already, or the evidence was not
// enough.
func (h *horizPlugin) widen(sess et.Session, ent *dbt.Entity, conf int, ev ...et.AdmissionEvidence) bool {
	added, _ := h.widenWhy(sess, ent, conf, ev...)
	return added
}

// widenWhy is widen that also says why an asset was not admitted: who
// decided and on what ground. The reason is empty for an asset admitted
// now or in scope already.
func (h *horizPlugin) widenWhy(sess et.Session, ent *dbt.Entity, conf int, ev ...et.AdmissionEvidence) (bool, string) {
	if ent == nil {
		return false, "the asset is not stored"
	}
	if st := sess.Scope().Standing(ent.Asset); st == et.InScope || st == et.StandingAdmitted {
		return false, ""
	}

	d, err := h.admit(sess, ent, conf, ev...)
	switch {
	case err != nil:
		return false, err.Error()
	case d.Outcome == et.Admitted:
		return true, ""
	}
	return false, strings.TrimSuffix(d.DecidedBy+": "+d.Rationale, ": ")
}

// admitIfOutOfScope asks the scope to admit an asset the signal ties to an
// in-scope one, such as an organization on the same contact record.
func (h *horizPlugin) admitIfOutOfScope(sess et.Session, ent *dbt.Entity, signal string) {
	_ = h.widen(sess, ent, 0, et.AdmissionEvidence{Signal: signal, Strength: et.StrengthStrong})
}

// admitAssociated sends the submission's strongest association with the
// scope (through a registrant, a certificate subject or a location) to the
// scope as evidence, and logs an admission.
func (h *horizPlugin) admitAssociated(e *et.Event) {
	assocs, err := e.Session.Scope().IsAssociated(&et.Association{Submission: e.Entity})
	if err != nil || len(assocs) == 0 {
		return
	}

	best := assocs[0]
	for _, a := range assocs[1:] {
		if a.Confidence > best.Confidence {
			best = a
		}
	}
	cites := append([]*dbt.Entity{best.BestMatch}, best.Evidence...)
	d, err := h.admit(e.Session, e.Entity, best.Confidence, et.AdmissionEvidence{Signal: et.SignalAssociation,
		Strength: et.StrengthStrong, Cites: cites, Detail: best.Rationale})
	if err == nil && d.Outcome == et.Admitted && d.DecidedBy != "matching" {
		e.Session.Log().Info(best.Rationale+"; admitted into scope", slog.Group("plugin", "name", h.name))
	}
}

func (h *horizPlugin) getRegisteredDomainEntity(sess et.Session, record *dbt.Entity) (*dbt.Entity, error) {
	dr, valid := record.Asset.(*oamreg.DomainRecord)
	if !valid {
		return nil, errors.New("failed to cast the DomainRecord")
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	if ents, err := sess.DB().FindEntitiesByContent(ctx, oam.FQDN, time.Time{}, 1, dbt.ContentFilters{
		"name": dr.Domain,
	}); err == nil && len(ents) == 1 {
		return ents[0], nil
	}

	return nil, fmt.Errorf("failed to obtain the registered domain name FQDN for: %s", dr.Domain)
}

func (h *horizPlugin) getRegisteredNetblockEntity(sess et.Session, record *dbt.Entity) (*dbt.Entity, error) {
	iprec, valid := record.Asset.(*oamreg.IPNetRecord)
	if !valid {
		return nil, errors.New("failed to cast the IPNetRecord")
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	if ents, err := sess.DB().FindEntitiesByContent(ctx, oam.Netblock, time.Time{}, 1, dbt.ContentFilters{
		"cidr": iprec.CIDR.String(),
	}); err == nil && len(ents) == 1 {
		return ents[0], nil
	}

	return nil, fmt.Errorf("failed to obtain the registered CIDR Netblock for: %s", iprec.CIDR.String())
}
