// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package fcc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// FacilityIDIdentifier is the Identifier type of a station's FCC facility
// ID.
const FacilityIDIdentifier = "fcc_facility_id"

// band is one of the FCC's station queries.
type band struct {
	Band     string   `json:"band"`
	QueryURL string   `json:"query_url"`
	Suffixes []string `json:"suffixes"`
	Services []string `json:"services"`
}

// stationRules are fcc_stations.json.
type stationRules struct {
	License        string         `json:"_license"`
	About          string         `json:"_about"`
	FieldSource    string         `json:"field_source"`
	CallSign       string         `json:"call_sign_pattern"`
	LicensedStatus []string       `json:"licensed_status"`
	Bands          []band         `json:"bands"`
	Fields         map[string]int `json:"fields"`
	callSign       *regexp.Regexp
}

// stationFields are the values read from a record, each named in fields.
var stationFields = []string{"call_sign", "service", "status", "city", "state", "facility_id", "licensee"}

var loadRules = sync.OnceValue(func() stationRules {
	var r stationRules
	dec := json.NewDecoder(bytes.NewReader(semantics.File("fcc_stations.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		panic("fcc_stations.json: " + err.Error())
	}
	if !strings.HasPrefix(r.FieldSource, "https://") || len(r.LicensedStatus) == 0 || len(r.Bands) == 0 {
		panic("fcc_stations.json: field_source, licensed_status and bands are required")
	}
	seen := map[string]bool{}
	for _, b := range r.Bands {
		if b.Band == "" || !strings.HasPrefix(b.QueryURL, "https://") || len(b.Suffixes) == 0 || len(b.Services) == 0 {
			panic("fcc_stations.json: each band needs band, query_url, suffixes and services")
		}
		for _, s := range b.Suffixes {
			if seen[s] {
				panic("fcc_stations.json: suffix " + s + " is in two bands")
			}
			seen[s] = true
		}
	}
	for _, f := range stationFields {
		if r.Fields[f] < 1 {
			panic("fcc_stations.json: fields needs a position for " + f)
		}
	}
	re, err := regexp.Compile(r.CallSign)
	if err != nil {
		panic("fcc_stations.json: call_sign_pattern: " + err.Error())
	}
	r.callSign = re
	return r
})

// callSign splits an organization's name into a call sign and its band
// suffix (WXYZ-FM, WXYZ AM), in the FCC's spelling. ok is false when the
// name is not a call sign with a band's suffix.
func callSign(name string) (call, suffix string, b band, ok bool) {
	n := strings.ToUpper(strings.Join(strings.Fields(name), "-"))
	call, suffix, found := strings.Cut(n, "-")
	r := loadRules()
	if !found || strings.Contains(suffix, "-") || !r.callSign.MatchString(call) {
		return "", "", band{}, false
	}
	for _, b := range r.Bands {
		if slices.Contains(b.Suffixes, suffix) {
			return call, suffix, b, true
		}
	}
	return "", "", band{}, false
}

// station is one record of a query's text output.
type station struct {
	CallSign, Service, Status, City, State, FacilityID, Licensee string
}

// parseQuery reads the records of a query's pipe-delimited output. A line
// that does not start with a pipe, or is too short, is skipped.
func parseQuery(body string) []station {
	r := loadRules()
	need := 0
	for _, f := range stationFields {
		need = max(need, r.Fields[f])
	}

	var out []station
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) <= need {
			continue
		}
		get := func(f string) string { return strings.TrimSpace(cols[r.Fields[f]]) }
		out = append(out, station{CallSign: strings.ToUpper(get("call_sign")), Service: get("service"),
			Status: get("status"), City: get("city"), State: get("state"), FacilityID: get("facility_id"),
			Licensee: get("licensee")})
	}
	return out
}

// licensedStation returns the licensed record of the call sign, written
// with or without its suffix: its status is a licensed one and its service
// one of the band's, not an auxiliary facility's.
func licensedStation(records []station, call, suffix string, b band) (station, bool) {
	r := loadRules()
	for _, s := range records {
		if (s.CallSign == call || s.CallSign == call+"-"+suffix) && slices.Contains(r.LicensedStatus, s.Status) &&
			slices.Contains(b.Services, s.Service) && s.Licensee != "" && s.Licensee != "-" {
			return s, true
		}
	}
	return station{}, false
}

func (h *licensee) check(e *et.Event) error {
	o, ok := e.Entity.Asset.(*oamorg.Organization)
	if !ok {
		return errors.New("failed to extract the Organization asset")
	}

	call, suffix, b, ok := callSign(o.Name)
	if !ok {
		if call, suffix, b, ok = callSign(o.LegalName); !ok {
			return nil
		}
	}

	since, err := support.TTLStartTime(e.Session.Config(),
		string(oam.Organization), string(oam.Organization), h.plugin.name)
	if err != nil {
		return err
	}
	src := &et.Source{Name: h.name, Confidence: h.plugin.source.Confidence}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, src, since) {
		return nil
	}

	s, found := h.query(e, call, suffix, b)
	support.MarkAssetMonitored(e.Session, e.Entity, src)
	if found {
		h.store(e, e.Entity, s)
	}
	return nil
}

// query asks the band's query for the call sign's records.
func (h *licensee) query(e *et.Event, call, suffix string, b band) (station, bool) {
	_ = support.WaitLimit(e.Session.Ctx(), h.plugin.rlimit)
	e.Session.NetSem().Acquire()
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL: b.QueryURL + "?call=" + url.QueryEscape(call) + "&list=4",
	})
	e.Session.NetSem().Release()
	if err != nil || resp.StatusCode != 200 {
		return station{}, false
	}
	return licensedStation(parseQuery(resp.Body), call, suffix, b)
}

// store records the station's facility ID and its licensee as the FCC
// states it (org.StoreLicensee).
func (h *licensee) store(e *et.Event, orgent *dbt.Entity, s station) {
	src := h.plugin.source
	if s.FacilityID != "" && s.FacilityID != "-" {
		_, _ = org.CreateOrgIdentifier(e.Session, orgent, FacilityIDIdentifier, s.FacilityID, src)
	}
	_ = org.StoreLicensee(e, orgent, s.Licensee, src, "station", s.CallSign, "facility_id", s.FacilityID,
		"handler", h.name)
}
