// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package propublica

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

// scheduleRReturn is a Form 990 return's Schedule R in the IRS e-file
// schema: an LLC the filer disregards, a foundation it controls, a
// sister organization no one controls, and a corporation the foundation
// controls.
const scheduleRReturn = `<?xml version="1.0" encoding="utf-8"?>
<Return returnVersion="2023v5.0">
 <ReturnHeader><Filer><EIN>990000001</EIN></Filer></ReturnHeader>
 <ReturnData>
  <IRS990ScheduleR>
   <IdDisregardedEntitiesGrp>
    <DisregardedEntityName><BusinessNameLine1Txt>ACME PROPERTIES LLC</BusinessNameLine1Txt></DisregardedEntityName>
    <EIN>990000002</EIN>
    <PrimaryActivitiesTxt>REAL ESTATE</PrimaryActivitiesTxt>
    <DirectControllingEntityName><BusinessNameLine1Txt>UTICA UNIVERSITY</BusinessNameLine1Txt></DirectControllingEntityName>
   </IdDisregardedEntitiesGrp>
   <IdRelatedTaxExemptOrgGrp>
    <RelatedOrganizationName><BusinessNameLine1Txt>UTICA UNIVERSITY FOUNDATION</BusinessNameLine1Txt></RelatedOrganizationName>
    <EIN>990000003</EIN>
    <DirectControllingEntityName><BusinessNameLine1Txt>UTICA UNIVERSITY</BusinessNameLine1Txt></DirectControllingEntityName>
    <ControlledOrganizationInd>X</ControlledOrganizationInd>
   </IdRelatedTaxExemptOrgGrp>
   <IdRelatedTaxExemptOrgGrp>
    <RelatedOrganizationName><BusinessNameLine1Txt>EXAMPLE ALUMNI ASSOCIATION</BusinessNameLine1Txt></RelatedOrganizationName>
    <EIN>990000004</EIN>
    <DirectControllingNACd>N/A</DirectControllingNACd>
   </IdRelatedTaxExemptOrgGrp>
   <IdRelatedOrgTxblCorpTrGrp>
    <RelatedOrganizationName><BusinessNameLine1Txt>ACME MEDIA INC</BusinessNameLine1Txt></RelatedOrganizationName>
    <EIN>990000005</EIN>
    <DirectControllingEntityName><BusinessNameLine1Txt>UTICA UNIVERSITY FOUNDATION</BusinessNameLine1Txt></DirectControllingEntityName>
   </IdRelatedOrgTxblCorpTrGrp>
  </IRS990ScheduleR>
 </ReturnData>
</Return>`

func TestScheduleR(t *testing.T) {
	got := scheduleR([]byte(scheduleRReturn))
	want := []relatedOrg{
		{Name: "ACME PROPERTIES LLC", EIN: "990000002", Controller: "UTICA UNIVERSITY", Part: "disregarded entity"},
		{Name: "UTICA UNIVERSITY FOUNDATION", EIN: "990000003", Controller: "UTICA UNIVERSITY", Controlled: true,
			Part: "related tax-exempt organization"},
		{Name: "EXAMPLE ALUMNI ASSOCIATION", EIN: "990000004", Part: "related tax-exempt organization"},
		{Name: "ACME MEDIA INC", EIN: "990000005", Controller: "UTICA UNIVERSITY FOUNDATION",
			Part: "related corporation or trust"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("scheduleR =\n%+v\nwant\n%+v", got, want)
	}

	ids := latestObjectIDs(`<a href="/nonprofits/download-xml?object_id=202341319349310404">XML</a>`+
		`<a href="/nonprofits/download-xml?object_id=202341319349310404">XML</a>`+
		`<a href="/nonprofits/download-xml?object_id=202231319349300203">XML</a>`, 3)
	if !slices.Equal(ids, []string{"202341319349310404", "202231319349300203"}) {
		t.Errorf("latest object IDs = %v", ids)
	}
	for in, want := range map[string]string{"990000001": "99-0000001", "10165097": "01-0165097", "x": "",
		"1234567890": ""} {
		if got := normEIN(in); got != want {
			t.Errorf("normEIN(%q) = %q, want %q", in, got, want)
		}
	}
}

// The newest return's Schedule R gives the organizations the filer controls
// and the one its foundation controls; the sister organization no one
// controls is not stored.
func TestFilingsStoreScheduleR(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Web().Reply("GET projects.propublica.org/nonprofits/api/v2/search.json", http.StatusOK,
		`{"organizations":[{"ein":990000001,"name":"UTICA UNIVERSITY"}]}`)
	sess.Web().Reply("GET projects.propublica.org/nonprofits/api/v2/organizations/990000001.json", http.StatusOK,
		`{"organization":{"ein":990000001,"strein":"99-0000001","name":"Utica University"},"filings_with_data":[]}`)
	sess.Web().Reply("GET projects.propublica.org/nonprofits/organizations/990000001", http.StatusOK,
		`<a href="/nonprofits/download-xml?object_id=202341319349310404">XML</a>`+
			`<a href="/nonprofits/download-xml?object_id=202231319349300203">XML</a>`)
	// the newest return is not in the data lake yet; the one before it is
	sess.Web().Reply("GET gt990datalake-rawdata.s3.amazonaws.com/EfileData/XmlFiles/202231319349300203_public.xml",
		http.StatusOK, scheduleRReturn)

	p := NewProPublica().(*propublica)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	p.filings = &filings{name: p.name + "-Filings-Handler", plugin: p}

	orgent := sess.Asset(t, &oamorg.Organization{ID: "utica:test", Name: "utica university"})
	sess.Scope().Add(orgent.Asset)
	if err := p.filings.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	children := func(ein string) int {
		o, err := org.FindOrgByIdentifier(sess, EINIdentifier, ein, p.source)
		if err != nil || o == nil {
			return -1
		}
		edges, _ := sess.DB().IncomingEdges(ctx, o, time.Time{}, "subsidiary")
		return len(edges)
	}
	for ein, want := range map[string]int{"99-0000002": 1, "99-0000003": 1, "99-0000005": 1, "99-0000004": -1} {
		if got := children(ein); got != want {
			t.Errorf("EIN %s: %d controlling relations (-1: not stored), want %d", ein, got, want)
		}
	}
	edges, _ := sess.DB().OutgoingEdges(ctx, orgent, time.Time{}, "subsidiary")
	if len(edges) != 2 {
		t.Errorf("the filer controls %d organizations, want 2", len(edges))
	}
}
