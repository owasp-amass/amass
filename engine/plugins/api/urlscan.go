// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

// urlscan reads urlscan.io's Search API for the public scans of the pages of
// a registered domain in scope, and stores the names in scope those scans
// loaded or were asked to load. It sends no key: the service answers the
// asking address under a quota, which every answer reports and this plugin
// keeps to (semantics urlscan.json).
type urlscan struct {
	name    string
	log     *slog.Logger
	rlimit  *rate.Limiter
	source  *et.Source
	catalog semantics.URLScan

	mu sync.Mutex
	// quiet is when the service may be asked again, once it has said the
	// quota is used up
	quiet time.Time
}

// urlscanName is a name the service's query takes as it is: a query is
// never built from anything else.
var urlscanName = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]*[a-z0-9])?)+$`)

func NewURLScan() et.Plugin {
	c := semantics.URLScanCatalog()
	return &urlscan{
		name:    "urlscan.io",
		rlimit:  rate.NewLimiter(rate.Every(time.Duration(c.RequestSeconds)*time.Second), 1),
		source:  &et.Source{Name: "urlscan.io", Confidence: 80},
		catalog: c,
	}
}

func (u *urlscan) Name() string { return u.name }

func (u *urlscan) Start(r et.Registry) error {
	u.log = r.Log().WithGroup("plugin").With("name", u.name)

	// Position 19 is one no other handler of names holds: several hold
	// theirs for themselves alone, the search scrapers at 33 to 37 among them.
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       u,
		Name:         u.name + "-Handler",
		Position:     19,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     u.check,
	}); err != nil {
		return err
	}

	u.log.Info("Plugin started")
	return nil
}

func (u *urlscan) Stop() { u.log.Info("Plugin stopped") }

func (u *urlscan) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}
	if !support.HasSLDInScope(e) {
		return nil
	}
	domain := strings.ToLower(strings.TrimSpace(fqdn.Name))
	if !urlscanName.MatchString(domain) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), u.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, u.source, since) {
		return nil
	}

	found, answered := u.search(e, domain)
	// a domain the service gave no answer for is asked about again
	if answered {
		support.MarkAssetMonitored(e.Session, e.Entity, u.source)
	}
	if len(found) > 0 {
		support.ProcessFQDNsWithSource(e, support.StoreFQDNsWithSource(e.Session, found, u.source, u.name,
			u.name+"-Handler"), u.source)
	}
	return nil
}

// search reads the scans of a domain's pages, a page of them at a time, and
// returns the names in scope they name and whether the service answered at
// all. It stops when the answers run out, at max_pages, or when the service
// says the quota is used up.
func (u *urlscan) search(e *et.Event, domain string) ([]string, bool) {
	group := slog.Group("plugin", "name", u.name, "handler", u.name+"-Handler")
	var names []string
	seen := map[string]bool{}
	scans, pages, days, after := 0, 0, 0, ""

	for pages < u.catalog.MaxPages {
		if wait := u.quietFor(); wait > 0 {
			e.Session.Log().Info("urlscan.io is not asked: its quota for this address is used up", "domain", domain,
				"again_in", wait.Round(time.Second).String(), group)
			break
		}

		resp, err := u.get(e, u.catalog.SearchURL(domain, after))
		if err != nil {
			e.Session.Log().Debug("urlscan.io search failed", "domain", domain, "error", err, group)
			break
		}
		u.heed(resp)
		if resp.StatusCode != http.StatusOK {
			e.Session.Log().Debug("urlscan.io search refused", "domain", domain, "status", resp.StatusCode, group)
			break
		}

		page, err := parseURLScan([]byte(resp.Body))
		if err != nil {
			e.Session.Log().Warn("urlscan.io answer not understood", "domain", domain, "error", err, group)
			break
		}
		pages++
		scans += len(page.hosts) / 2
		days = page.days
		for _, n := range page.hosts {
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: n}, 0); conf > 0 {
				names = append(names, n)
			}
		}
		if after = page.after; after == "" || len(page.hosts)/2 < u.catalog.PageSize {
			break
		}
	}

	if pages > 0 {
		e.Session.Log().Info("urlscan.io searched", "domain", domain, "scans", scans, "pages", pages,
			"names", len(names), "days_searched", days, group)
	}
	return names, pages > 0
}

// get sends one paced request.
func (u *urlscan) get(e *et.Event, target string) (*amasshttp.Response, error) {
	_ = support.WaitLimit(e.Session.Ctx(), u.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	return amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL:    target,
		Header: amasshttp.Header{"Accept": []string{"application/json"}},
	})
}

// heed reads what an answer says of the quota: when none is left, or the
// service answers 429, nothing more is asked until the quota is renewed.
func (u *urlscan) heed(resp *amasshttp.Response) {
	left, after := urlscanHeader(resp, "X-Rate-Limit-Remaining"), urlscanHeader(resp, "X-Rate-Limit-Reset-After")
	if resp.StatusCode != http.StatusTooManyRequests && left != "0" {
		return
	}

	wait := time.Duration(u.catalog.MaxQuietSeconds) * time.Second
	if secs, err := strconv.Atoi(after); err == nil && secs >= 0 && time.Duration(secs)*time.Second < wait {
		wait = time.Duration(secs) * time.Second
	}
	u.mu.Lock()
	if until := time.Now().Add(wait); until.After(u.quiet) {
		u.quiet = until
	}
	u.mu.Unlock()
}

// quietFor returns how long the service is still not to be asked.
func (u *urlscan) quietFor() time.Duration {
	u.mu.Lock()
	defer u.mu.Unlock()
	return time.Until(u.quiet)
}

// urlscanHeader returns a header of an answer, however its name is cased.
func urlscanHeader(resp *amasshttp.Response, name string) string {
	for k, v := range resp.Header {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
	}
	return ""
}

// urlscanPage is one page of a search's answer: for each scan, the host of
// the page it loaded and the host it was asked to load (two entries a scan,
// either of which may be empty); the sort value of its last scan, which the
// next page is asked for by; and how many days back the service looked.
type urlscanPage struct {
	hosts []string
	after string
	days  int
}

// parseURLScan reads a search answer. An answer without a results list is
// not one, and is an error.
func parseURLScan(data []byte) (urlscanPage, error) {
	var doc struct {
		Results *[]struct {
			Task struct {
				Domain string `json:"domain"`
			} `json:"task"`
			Page struct {
				Domain string `json:"domain"`
			} `json:"page"`
			Sort []json.RawMessage `json:"sort"`
		} `json:"results"`
		Days int `json:"search_date_limit_days"`
	}
	var out urlscanPage
	if err := json.Unmarshal(data, &doc); err != nil {
		return out, err
	}
	if doc.Results == nil {
		return out, errors.New("the answer lists no results")
	}

	out.days = doc.Days
	clean := func(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }
	for _, r := range *doc.Results {
		out.hosts = append(out.hosts, clean(r.Page.Domain), clean(r.Task.Domain))
		var sort []string
		for _, v := range r.Sort {
			sort = append(sort, strings.Trim(string(v), `"`))
		}
		out.after = strings.Join(sort, ",")
	}
	return out, nil
}
