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

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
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
	// anchored keeps, by session and organization, the organizations
	// outside the scope whose official website is in it (expandFromWebsite)
	anchored map[string]bool
	// budgets count, by session, what the expansion admitted by itself and
	// how many candidates it asked the main model about (budget.go)
	budgets map[string]*runBudget
	// unlisten ends the plugin's hearing of what collectors store about
	// organizations (support.OnOrgEvidence), and unlistenCandidates of what
	// an examination stores about a candidate (support.OnCandidateEvidence)
	unlisten, unlistenCandidates func()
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
		anchored:   make(map[string]bool),
		budgets:    make(map[string]*runBudget),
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

	// a collector that stored something about an organization says so, and
	// so does a handler that examined a candidate
	h.unlisten = support.OnOrgEvidence(h.evidenceStored)
	h.unlistenCandidates = support.OnCandidateEvidence(h.scoreCandidate)

	h.log.Info("Plugin started")
	return nil
}

func (h *horizPlugin) Stop() {
	for _, unlisten := range []func(){h.unlisten, h.unlistenCandidates} {
		if unlisten != nil {
			unlisten()
		}
	}
	h.log.Info("Plugin stopped")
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
	if standsInScope(sess, ent) {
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
