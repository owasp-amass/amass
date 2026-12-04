// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamurl "github.com/owasp-amass/open-asset-model/url"
	"golang.org/x/time/rate"
)

const lunarCyberEndpoint = "https://api.lunarcyber.com/domain-exposure?domain="

type lunarExposureResponse struct {
	RequestUUID string       `json:"requestUuid"`
	Domain      string       `json:"domain"`
	PeriodFrom  string       `json:"periodFrom"`
	PeriodTo    string       `json:"periodTo"`
	Status      string       `json:"status"`
	Report      *lunarReport `json:"report"`
}

type lunarReport struct {
	Domain string `json:"domain"`
	Period struct {
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"period"`
	Summary struct {
		TotalEvents       int    `json:"total_events"`
		InfostealerEvents int    `json:"infostealer_events"`
		DataBreachEvents  int    `json:"data_breach_events"`
		EmployeeEvents    int    `json:"employee_events"`
		ClientEvents      int    `json:"client_events"`
		FirstSeen         string `json:"first_seen"`
		LastSeen          string `json:"last_seen"`
	} `json:"summary"`
	InfostealerSummary struct {
		TotalEvents             int    `json:"total_events"`
		EmployeeEvents          int    `json:"employee_events"`
		ClientEvents            int    `json:"client_events"`
		MalwareFamiliesObserved int    `json:"malware_families_observed"`
		EventsWithOSContext     int    `json:"events_with_os_context"`
		FirstSeen               string `json:"first_seen"`
		LastSeen                string `json:"last_seen"`
	} `json:"infostealer_summary"`
	DataBreachSummary struct {
		TotalEvents                 int    `json:"total_events"`
		EmployeeEvents              int    `json:"employee_events"`
		ClientEvents                int    `json:"client_events"`
		KnownBreachSourcesCount     int    `json:"known_breach_sources_count"`
		EventsFromKnownBreachSource int    `json:"events_from_known_breach_sources"`
		EventsFromCombolistSource   int    `json:"events_from_combolist_sources"`
		FirstSeen                   string `json:"first_seen"`
		LastSeen                    string `json:"last_seen"`
	} `json:"data_breach_summary"`
	MalwareFamilyBreakdown []struct {
		Family string `json:"family"`
		Events int    `json:"events"`
	} `json:"malware_family_breakdown"`
	OSBreakdown []struct {
		OSFamily          string `json:"os_family"`
		InfostealerEvents int    `json:"infostealer_events"`
	} `json:"os_breakdown"`
	AntivirusBreakdown []struct {
		Antivirus string `json:"antivirus"`
		Events    int    `json:"events"`
	} `json:"antivirus_breakdown"`
	ServiceClassificationBreakdown []struct {
		Service string `json:"service"`
		Events  int    `json:"events"`
	} `json:"service_classification_breakdown"`
	TopLoginURLs []struct {
		URL            string `json:"url"`
		Events         int    `json:"events"`
		EmployeeEvents int    `json:"employee_events"`
		ClientEvents   int    `json:"client_events"`
	} `json:"top_login_urls"`
	CountryBreakdown []struct {
		Country string `json:"country"`
		Events  int    `json:"events"`
	} `json:"country_breakdown"`
}

type lunarCyber struct {
	name       string
	log        *slog.Logger
	rlimit     *rate.Limiter
	transforms []string
	source     *et.Source
}

// NewLunarCyber returns the Lunar Cyber Domain Exposure enrichment plugin.
func NewLunarCyber() et.Plugin {
	limit := rate.Every(2 * time.Second)

	return &lunarCyber{
		name:       "LunarCyber",
		rlimit:     rate.NewLimiter(limit, 1),
		transforms: []string{string(oam.FQDN), string(oam.URL)},
		source: &et.Source{
			Name:       "LunarCyber",
			Confidence: 80,
		},
	}
}

func (lc *lunarCyber) Name() string {
	return lc.name
}

func (lc *lunarCyber) Start(r et.Registry) error {
	lc.log = r.Log().WithGroup("plugin").With("name", lc.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       lc,
		Name:         lc.name + "-Handler",
		Position:     38,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   lc.transforms,
		EventType:    oam.FQDN,
		Callback:     lc.check,
	}); err != nil {
		return err
	}

	lc.log.Info("Plugin started")
	return nil
}

func (lc *lunarCyber) Stop() {
	if lc.log != nil {
		lc.log.Info("Plugin stopped")
	}
}

func (lc *lunarCyber) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	matches, err := e.Session.Config().CheckTransformations(string(oam.FQDN), append(lc.transforms, lc.name)...)
	if err != nil || matches.Len() == 0 {
		return nil
	}

	since, err := lc.ttlStartTime(e)
	if err != nil {
		return err
	}

	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, lc.source, since) {
		return nil
	}

	resp := lc.fetch(e, fqdn.Name)
	support.MarkAssetMonitored(e.Session, e.Entity, lc.source)
	if resp == nil || resp.Report == nil || resp.Status != "REPORT_READY" {
		return nil
	}

	lc.storeProperties(e, fqdn.Name, resp.Report)

	if matches.IsMatch(string(oam.FQDN)) || matches.IsMatch(lc.name) {
		names := lc.extractInScopeFQDNs(e, fqdn.Name, resp.Report)
		if entities := support.StoreFQDNsWithSource(e.Session, names, lc.source, lc.name, lc.name+"-Handler"); len(entities) > 0 {
			support.ProcessFQDNsWithSource(e, entities, lc.source)
		}
	}

	if matches.IsMatch(string(oam.URL)) || matches.IsMatch(lc.name) {
		urls := lc.extractInScopeURLs(e, resp.Report)
		if urlEntities := lc.storeURLs(e, urls); len(urlEntities) > 0 {
			lc.processURLs(e, urlEntities)
		}
	}

	return nil
}

func (lc *lunarCyber) ttlStartTime(e *et.Event) (time.Time, error) {
	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), lc.name)
	if err == nil {
		return since, nil
	}
	return support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.URL), lc.name)
}

func (lc *lunarCyber) fetch(e *et.Event, domain string) *lunarExposureResponse {
	if err := lc.rlimit.Wait(e.Session.Ctx()); err != nil {
		return nil
	}
	e.Session.NetSem().Acquire()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL: lunarCyberEndpoint + url.QueryEscape(domain),
		Header: amasshttp.Header{
			"Accept": []string{"application/json"},
		},
	})
	cancel()
	e.Session.NetSem().Release()
	if err != nil || resp == nil || resp.Body == "" {
		return nil
	}

	return parseLunarExposureResponse(resp.Body)
}

func parseLunarExposureResponse(body string) *lunarExposureResponse {
	if strings.TrimSpace(body) == "" {
		return nil
	}

	var result lunarExposureResponse
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		return nil
	}
	return &result
}

func buildExposureProperties(report *lunarReport) []*oamgen.SimpleProperty {
	if report == nil || report.Summary.TotalEvents == 0 {
		return nil
	}

	props := []*oamgen.SimpleProperty{
		{
			PropertyName: "lunarcyber_exposure_summary",
			PropertyValue: fmt.Sprintf(
				"total=%d infostealer=%d data_breach=%d employee=%d client=%d first_seen=%s last_seen=%s",
				report.Summary.TotalEvents,
				report.Summary.InfostealerEvents,
				report.Summary.DataBreachEvents,
				report.Summary.EmployeeEvents,
				report.Summary.ClientEvents,
				report.Summary.FirstSeen,
				report.Summary.LastSeen,
			),
		},
	}

	if report.InfostealerSummary.TotalEvents > 0 {
		props = append(props, &oamgen.SimpleProperty{
			PropertyName: "lunarcyber_infostealer_events",
			PropertyValue: fmt.Sprintf(
				"total=%d families=%d os_context=%d first_seen=%s last_seen=%s",
				report.InfostealerSummary.TotalEvents,
				report.InfostealerSummary.MalwareFamiliesObserved,
				report.InfostealerSummary.EventsWithOSContext,
				report.InfostealerSummary.FirstSeen,
				report.InfostealerSummary.LastSeen,
			),
		})
	}

	if report.DataBreachSummary.TotalEvents > 0 {
		props = append(props, &oamgen.SimpleProperty{
			PropertyName: "lunarcyber_data_breach_events",
			PropertyValue: fmt.Sprintf(
				"total=%d known_sources=%d breach=%d combolist=%d first_seen=%s last_seen=%s",
				report.DataBreachSummary.TotalEvents,
				report.DataBreachSummary.KnownBreachSourcesCount,
				report.DataBreachSummary.EventsFromKnownBreachSource,
				report.DataBreachSummary.EventsFromCombolistSource,
				report.DataBreachSummary.FirstSeen,
				report.DataBreachSummary.LastSeen,
			),
		})
	}

	if families := formatCountBreakdown(len(report.MalwareFamilyBreakdown), func(i int) (string, int) {
		return report.MalwareFamilyBreakdown[i].Family, report.MalwareFamilyBreakdown[i].Events
	}); families != "" {
		props = append(props, &oamgen.SimpleProperty{
			PropertyName:  "lunarcyber_malware_families",
			PropertyValue: families,
		})
	}

	if services := formatCountBreakdown(len(report.ServiceClassificationBreakdown), func(i int) (string, int) {
		return report.ServiceClassificationBreakdown[i].Service, report.ServiceClassificationBreakdown[i].Events
	}); services != "" {
		props = append(props, &oamgen.SimpleProperty{
			PropertyName:  "lunarcyber_affected_services",
			PropertyValue: services,
		})
	}

	if osList := formatCountBreakdown(len(report.OSBreakdown), func(i int) (string, int) {
		return report.OSBreakdown[i].OSFamily, report.OSBreakdown[i].InfostealerEvents
	}); osList != "" {
		props = append(props, &oamgen.SimpleProperty{
			PropertyName:  "lunarcyber_infected_os",
			PropertyValue: osList,
		})
	}

	if avList := formatCountBreakdown(len(report.AntivirusBreakdown), func(i int) (string, int) {
		return report.AntivirusBreakdown[i].Antivirus, report.AntivirusBreakdown[i].Events
	}); avList != "" {
		props = append(props, &oamgen.SimpleProperty{
			PropertyName:  "lunarcyber_antivirus",
			PropertyValue: avList,
		})
	}

	if countries := formatCountBreakdown(len(report.CountryBreakdown), func(i int) (string, int) {
		return report.CountryBreakdown[i].Country, report.CountryBreakdown[i].Events
	}); countries != "" {
		props = append(props, &oamgen.SimpleProperty{
			PropertyName:  "lunarcyber_countries",
			PropertyValue: countries,
		})
	}

	return props
}

func formatCountBreakdown(n int, item func(i int) (string, int)) string {
	const maxItems = 10
	var parts []string

	for i := 0; i < n && len(parts) < maxItems; i++ {
		label, count := item(i)
		label = strings.TrimSpace(label)
		if label == "" || count <= 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", label, count))
	}

	return strings.Join(parts, ", ")
}

func (lc *lunarCyber) storeProperties(e *et.Event, domain string, report *lunarReport) {
	props := buildExposureProperties(report)
	if len(props) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Second)
	defer cancel()

	for _, prop := range props {
		if _, err := e.Session.DB().CreateEntityProperty(ctx, e.Entity, prop); err != nil {
			e.Session.Log().Error(err.Error(), slog.Group("plugin", "name", lc.name, "handler", lc.name+"-Handler"))
		}
	}

	e.Session.Log().Info(
		fmt.Sprintf("%s domain exposure: total=%d infostealer=%d data_breach=%d",
			domain, report.Summary.TotalEvents, report.Summary.InfostealerEvents, report.Summary.DataBreachEvents),
		slog.Group("plugin", "name", lc.name, "handler", lc.name+"-Handler"),
	)
}

func (lc *lunarCyber) extractInScopeFQDNs(e *et.Event, baseDomain string, report *lunarReport) []string {
	subs := stringset.New()
	defer subs.Close()

	for _, candidate := range extractReportFQDNs(baseDomain, report) {
		if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: candidate}, 0); conf > 0 {
			subs.Insert(candidate)
		}
	}

	return subs.Slice()
}

func extractReportFQDNs(baseDomain string, report *lunarReport) []string {
	if report == nil {
		return nil
	}

	subs := stringset.New()
	defer subs.Close()

	base := strings.ToLower(strings.TrimSpace(baseDomain))
	for _, entry := range report.TopLoginURLs {
		for _, candidate := range support.ScrapeSubdomainNames(entry.URL) {
			name := strings.ToLower(strings.Trim(amassdns.RemoveAsteriskLabel(candidate), "."))
			if name == "" || name == base {
				continue
			}
			subs.Insert(name)
		}
	}

	return subs.Slice()
}

func (lc *lunarCyber) extractInScopeURLs(e *et.Event, report *lunarReport) []*oamurl.URL {
	var results []*oamurl.URL
	seen := stringset.New()
	defer seen.Close()

	for _, u := range extractReportURLs(report) {
		if seen.Has(u.Raw) {
			continue
		}
		if _, conf := e.Session.Scope().IsAssetInScope(u, 0); conf > 0 {
			seen.Insert(u.Raw)
			results = append(results, u)
		}
	}

	return results
}

func extractReportURLs(report *lunarReport) []*oamurl.URL {
	if report == nil {
		return nil
	}

	var urls []*oamurl.URL
	for _, entry := range report.TopLoginURLs {
		raw := strings.TrimSpace(entry.URL)
		if raw == "" || strings.Contains(raw, "*") {
			continue
		}
		if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
			continue
		}
		if parsed := support.RawURLToOAM(raw); parsed != nil && parsed.Host != "" {
			urls = append(urls, parsed)
		}
	}

	return urls
}

func (lc *lunarCyber) storeURLs(e *et.Event, urls []*oamurl.URL) []*dbt.Entity {
	var assets []*dbt.Entity
	if len(urls) == 0 {
		return assets
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 15*time.Second)
	defer cancel()

	for _, u := range urls {
		a, err := e.Session.DB().CreateAsset(ctx, u)
		if err != nil || a == nil {
			continue
		}
		assets = append(assets, a)
		_, _ = e.Session.DB().CreateEntityProperty(ctx, a, &oamgen.SourceProperty{
			Source:     lc.source.Name,
			Confidence: lc.source.Confidence,
		})
	}

	return assets
}

func (lc *lunarCyber) processURLs(e *et.Event, assets []*dbt.Entity) {
	for _, a := range assets {
		if u, ok := a.Asset.(*oamurl.URL); ok && u != nil {
			_ = e.Dispatcher.DispatchEvent(&et.Event{
				Name:    u.Raw,
				Entity:  a,
				Session: e.Session,
			})
		}
	}
}
