// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package companieshouse finds the companies whose registered office is a UK
// street address in the register of Companies House, the UK's registrar of
// companies. Its API is free, with a key anyone can register for. The
// advanced company search is asked for the active companies at the
// address's postcode; its match is loose, so a company is kept only when its
// registered office has the same postcode, house number, street and unit.
//
// Each company is stored with its company number (its registration in
// Great Britain) and tied to the address through a ContactRecord. An address
// that more than maxAtAddress companies use, such as a formation agent's or
// an accountant's, names none of them as its own: it is reported as shared
// and nothing is stored. Without a key the collector does nothing.
package companieshouse

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	orgsupport "github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

const (
	// searchSize is how many companies one search returns, at most.
	searchSize = 500
	// maxAtAddress is the most companies an address may be the registered
	// office of and still be taken for theirs. The street-address seed
	// reports an address held by more than ten organizations as shared,
	// alike.
	maxAtAddress = 10
	// registerPage is the public register's page for a company.
	registerPage = "https://find-and-update.company-information.service.gov.uk/company/"
)

type plugin struct {
	name   string
	api    string
	rlimit *rate.Limiter
	source *et.Source
	log    *slog.Logger
}

// NewCompaniesHouse returns the Companies House collector.
func NewCompaniesHouse() et.Plugin {
	return &plugin{
		name: "Companies-House",
		api:  "https://api.company-information.service.gov.uk/advanced-search/companies",
		// the API allows 600 requests in five minutes for a key
		rlimit: rate.NewLimiter(rate.Every(time.Second), 1),
		source: &et.Source{Name: "Companies-House", Confidence: 90},
	}
}

func (p *plugin) Name() string { return p.name }

// CredentialFields names the credentials the data source needs.
func (p *plugin) CredentialFields() []string { return []string{"apikey"} }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-StreetAddress",
		Position:     45,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.Organization)},
		EventType:    oam.StreetAddress,
		Callback:     p.check,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() { p.log.Info("Plugin stopped") }

// company is one company the search returns.
type company struct {
	Name    string `json:"company_name"`
	Number  string `json:"company_number"`
	Status  string `json:"company_status"`
	Created string `json:"date_of_creation"`
	Office  *struct {
		Line1    string `json:"address_line_1"`
		Line2    string `json:"address_line_2"`
		Locality string `json:"locality"`
		Postcode string `json:"postal_code"`
	} `json:"registered_office_address"`
}

type searchResult struct {
	Items []company `json:"items"`
}

func (p *plugin) check(e *et.Event) error {
	loc, ok := e.Entity.Asset.(*contact.StreetAddress)
	if !ok {
		return errors.New("failed to extract the StreetAddress asset")
	}
	postcode := plainPostcode(loc.PostalCode)
	if strings.ToUpper(support.CountryToAlpha2Code(strings.TrimSpace(loc.Country))) != "GB" || postcode == "" ||
		strings.TrimSpace(loc.BuildingNumber) == "" || strings.TrimSpace(loc.StreetName) == "" {
		return nil
	}

	key := p.key(e)
	if key == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.StreetAddress), string(oam.Organization), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	companies, err := p.search(e, key, loc.PostalCode)
	if err != nil {
		// not marked: the address is asked about again later
		e.Session.Log().Info("Companies House search failed", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}

	var found []company
	for _, c := range companies {
		if at(loc, postcode, c) {
			found = append(found, c)
		}
	}
	if len(found) > maxAtAddress {
		e.Session.Log().Info("a shared address: more companies have their registered office at it than are "+
			"taken for its own", "address", loc.Address, "companies", len(found), "most", maxAtAddress,
			slog.Group("plugin", "name", p.name))
	} else {
		for _, c := range found {
			p.store(e, c)
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// key returns the first API key the configuration has, or "".
func (p *plugin) key(e *et.Event) string {
	ds := e.Session.Config().GetDataSourceConfig(p.name)
	if ds == nil {
		return ""
	}
	for _, cr := range ds.Creds {
		if cr != nil && cr.Apikey != "" {
			return cr.Apikey
		}
	}
	return ""
}

// search asks for the active companies at the postcode. A postcode with no
// companies is answered 404, which is no error.
func (p *plugin) search(e *et.Event, key, postcode string) ([]company, error) {
	_ = support.WaitLimit(e.Session.Ctx(), p.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	q := url.Values{}
	q.Set("location", strings.ToUpper(strings.TrimSpace(postcode)))
	q.Set("company_status", "active")
	q.Set("size", fmt.Sprint(searchSize))
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		// the key is the user name of basic authentication, with no password
		URL:    p.api + "?" + q.Encode(),
		Header: amasshttp.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(key+":"))}},
	})
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case 200:
	case 404:
		return nil, nil
	default:
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var r searchResult
	if err := json.Unmarshal([]byte(resp.Body), &r); err != nil {
		return nil, err
	}
	return r.Items, nil
}

// at reports whether the company's registered office is the address: the
// same postcode, house number, street and unit.
func at(loc *contact.StreetAddress, postcode string, c company) bool {
	if c.Office == nil || c.Name == "" || c.Number == "" || plainPostcode(c.Office.Postcode) != postcode {
		return false
	}
	line := c.Office.Line1
	if support.SplitStreetLine(line) == nil && strings.TrimSpace(c.Office.Line2) != "" {
		line += ", " + c.Office.Line2
	}
	return support.SameStreetLine(loc, support.SplitStreetLine(line), "GB")
}

// plainPostcode is a postcode in capitals without spaces, "SW1A 1AA" as
// "SW1A1AA".
func plainPostcode(s string) string {
	return strings.ToUpper(strings.Join(strings.Fields(s), ""))
}

// store records a company whose registered office is the address: tied to
// it through a ContactRecord, with its company number.
func (p *plugin) store(e *et.Event, c company) {
	o := &oamorg.Organization{
		Name: c.Name, LegalName: c.Name, Jurisdiction: "GB", RegistrationID: c.Number,
		FoundingDate: c.Created, Active: c.Status == "active",
	}
	orgent := orgsupport.OrgAtAddress(e, e.Entity, o, registerPage+url.PathEscape(c.Number), p.source)
	if orgent == nil {
		return
	}
	support.OrgEvidenceStored(e.Session, orgent)

	orgsupport.DispatchOrg(e, orgent)
	e.Session.Log().Info("company registered at the street address", "org", c.Name, "number", c.Number,
		slog.Group("plugin", "name", p.name))
}
