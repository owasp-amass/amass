// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package fcc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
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
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// FacilityIDIdentifier is the Identifier type of a station's FCC facility
// ID.
const FacilityIDIdentifier = "fcc_facility_id"

// stationRules are fcc_stations.json.
type stationRules struct {
	License        string         `json:"_license"`
	About          string         `json:"_about"`
	FMQueryURL     string         `json:"fm_query_url"`
	FieldSource    string         `json:"field_source"`
	CallSign       string         `json:"call_sign_pattern"`
	LicensedStatus []string       `json:"licensed_status"`
	Services       []string       `json:"services"`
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
	if !strings.HasPrefix(r.FMQueryURL, "https://") || !strings.HasPrefix(r.FieldSource, "https://") ||
		len(r.LicensedStatus) == 0 || len(r.Services) == 0 {
		panic("fcc_stations.json: fm_query_url, field_source, licensed_status and services are required")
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

// callSign returns the call sign an organization's name is, in the FCC's
// spelling (WXYZ-FM), or "" when the name is not one.
func callSign(name string) string {
	n := strings.ToUpper(strings.Join(strings.Fields(name), "-"))
	if loadRules().callSign.MatchString(n) {
		return n
	}
	return ""
}

// station is one record of the FM Query's text output.
type station struct {
	CallSign, Service, Status, City, State, FacilityID, Licensee string
}

// parseFMQuery reads the records of the FM Query's pipe-delimited output.
// A line that does not start with a pipe, or is too short, is skipped.
func parseFMQuery(body string) []station {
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

// licensedStation returns the licensed record of the call sign: its status
// is a licensed one and its service a station's, not an auxiliary
// facility's.
func licensedStation(records []station, call string) (station, bool) {
	r := loadRules()
	for _, s := range records {
		if s.CallSign == call && slices.Contains(r.LicensedStatus, s.Status) &&
			slices.Contains(r.Services, s.Service) && s.Licensee != "" && s.Licensee != "-" {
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

	call := callSign(o.Name)
	if call == "" {
		call = callSign(o.LegalName)
	}
	if call == "" {
		return nil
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

	s, found := h.query(e, call)
	support.MarkAssetMonitored(e.Session, e.Entity, src)
	if found {
		h.store(e, e.Entity, s)
	}
	return nil
}

// query asks the FM Query for the call sign's records.
func (h *licensee) query(e *et.Event, call string) (station, bool) {
	_ = support.WaitLimit(e.Session.Ctx(), h.plugin.rlimit)
	e.Session.NetSem().Acquire()
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL: h.plugin.fmq + "?call=" + url.QueryEscape(call) + "&list=4",
	})
	e.Session.NetSem().Release()
	if err != nil || resp.StatusCode != 200 {
		return station{}, false
	}
	return licensedStation(parseFMQuery(resp.Body), call)
}

// store records the station's facility ID and its licensee as the FCC states
// it: the licensee --org_unit--> the station. A licensee that is the
// station itself stores no edge.
func (h *licensee) store(e *et.Event, orgent *dbt.Entity, s station) {
	src := h.plugin.source
	if s.FacilityID != "" && s.FacilityID != "-" {
		_, _ = org.CreateOrgIdentifier(e.Session, orgent, FacilityIDIdentifier, s.FacilityID, src)
	}

	lic, err := org.CreateOrgAsset(e.Session, nil, nil, &oamorg.Organization{Name: s.Licensee}, src)
	if err != nil || lic == nil || lic.ID == orgent.ID {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	if _, err := support.Relate(ctx, e.Session, lic, &oamgen.SimpleRelation{Name: "org_unit"}, orgent,
		src); err != nil {
		return
	}
	e.Session.Log().Info("broadcast licensee stored", "station", s.CallSign, "facility_id", s.FacilityID,
		"licensee", s.Licensee, slog.Group("plugin", "name", h.plugin.name, "handler", h.name))
	support.OrgEvidenceStored(e.Session, orgent)
	org.DispatchOrg(e, lic)
}
