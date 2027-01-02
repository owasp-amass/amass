// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package edgar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

const acmeCIK = "0009990001"

// filing is one entry of a submissions list.
type filing struct{ form, date, items string }

// acmeSubmissions is Acme's submissions with the filings, numbered from 0.
func acmeSubmissions(list ...filing) *submissions {
	sub := &submissions{CIK: acmeCIK, Name: "Acme Holdings Inc"}
	r := &sub.Filings.Recent
	for i, f := range list {
		r.AccessionNumber = append(r.AccessionNumber, fmt.Sprintf("0009990001-26-%06d", i))
		r.Form = append(r.Form, f.form)
		r.FilingDate = append(r.FilingDate, f.date)
		r.PrimaryDocument = append(r.PrimaryDocument, "doc.htm")
		r.Items = append(r.Items, f.items)
	}
	return sub
}

func forms(found []graph.MergerFiling) string {
	var out []string
	for _, f := range found {
		out = append(out, f.Form)
	}
	return strings.Join(out, ",")
}

func TestMergerFilingsAreStoredOnTheCIK(t *testing.T) {
	day := func(ago int) string { return time.Now().AddDate(0, 0, -ago).Format(time.DateOnly) }
	body, err := json.Marshal(acmeSubmissions(
		filing{"8-K", day(5), "2.01,5.01,9.01"},
		filing{"SC TO-T/A", day(20), ""},
		filing{"SC TO-T", day(30), ""},
		filing{"8-K", day(31), "1.01,9.01"},
		filing{"10-Q", day(40), ""},
		filing{"SCHEDULE 13D", day(50), ""},
		filing{"DEFM14A", "2011-03-01", ""},
	))
	if err != nil {
		t.Fatal(err)
	}

	sess := plugintest.NewSession(t)
	sess.TTL(60)
	var logged bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logged, nil)))
	web := sess.Web()
	web.Reply("GET www.sec.gov/files/company_tickers.json", http.StatusOK,
		`{"0":{"cik_str":9990001,"ticker":"ACMX","title":"Acme Holdings Inc"}}`)
	web.Reply("GET data.sec.gov/submissions/CIK"+acmeCIK+".json", http.StatusOK, string(body))

	ed := NewEDGAR().(*edgar)
	ed.rlimit = rate.NewLimiter(rate.Inf, 1)
	ed.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	ed.filings = &filings{name: ed.name + "-Filings-Handler", plugin: ed}

	orgent := sess.Asset(t, &oamorg.Organization{ID: "acme:test", Name: "Acme Holdings Inc"})
	sess.Scope().Add(orgent.Asset)
	d := &plugintest.Dispatcher{}
	if err := ed.filings.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: d}); err != nil {
		t.Fatal(err)
	}

	// The filings cost no request beyond the two the plugin already makes.
	if got := web.Requests(); len(got) != 2 {
		t.Errorf("requests = %v", got)
	}

	// The CIK is the only asset joined to the organization, and it leads to
	// nothing else.
	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, orgent, time.Time{})
	if err != nil || len(edges) != 1 {
		t.Fatalf("edges of the organization = %v, %v", edges, err)
	}
	ident, err := sess.DB().FindEntityById(ctx, edges[0].ToEntity.ID)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := ident.Asset.(*general.Identifier); !ok || id.Type != CIKIdentifier || id.ID != acmeCIK {
		t.Fatalf("the organization is joined to %+v", ident.Asset)
	}
	if out, _ := sess.DB().OutgoingEdges(ctx, ident, time.Time{}); len(out) != 0 {
		t.Errorf("edges of the CIK = %v", out)
	}
	if in, _ := sess.DB().IncomingEdges(ctx, orgent, time.Time{}); len(in) != 0 {
		t.Errorf("edges to the organization = %v", in)
	}
	orgs, err := sess.DB().FindEntitiesByType(ctx, oam.Organization, time.Now().Add(-time.Hour), 0)
	if err != nil || len(orgs) != 1 {
		t.Errorf("organizations = %v, %v", orgs, err)
	}

	// Nothing is sent to the engine, and the scope is as it was.
	if len(d.Events()) != 0 {
		t.Errorf("dispatched %v", d.Names())
	}
	sc := sess.Scope()
	if len(sc.Organizations()) != 1 || len(sc.Domains())+len(sc.Addresses())+len(sc.CIDRs())+len(sc.ASNs()) != 0 {
		t.Errorf("scope = %v, %v, %v, %v, %v", sc.Organizations(), sc.Domains(), sc.Addresses(), sc.CIDRs(), sc.ASNs())
	}

	about := func(form string) string { return loadMergerRules().Forms[form].About }
	page := "https://www.sec.gov/Archives/edgar/data/9990001/"
	want := []graph.MergerFiling{
		{Form: "8-K", About: about("8-K"), Date: day(5), Accession: "0009990001-26-000000",
			URL: page + "000999000126000000/0009990001-26-000000-index.htm"},
		{Form: "SC TO-T", About: about("SC TO-T"), Date: day(30), Accession: "0009990001-26-000002",
			URL: page + "000999000126000002/0009990001-26-000002-index.htm"},
		{Form: "SCHEDULE 13D", About: about("SCHEDULE 13D"), Date: day(50), Accession: "0009990001-26-000005",
			URL: page + "000999000126000005/0009990001-26-000005-index.htm"},
	}
	got, err := graph.MergerFilings(ctx, oamrepo.New(sess.DB(), sess.Config()), ident.ID)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("filings = %+v, %v\nwant %+v", got, err, want)
	}
	tags, err := sess.DB().FindEntityTags(ctx, ident, time.Time{}, graph.MergerFilingProperty)
	if err != nil || len(tags) != len(want) {
		t.Fatalf("properties = %v, %v", tags, err)
	}
	if p := tags[0].Property.(*general.SimpleProperty); p.DataSource != ed.source.Name {
		t.Errorf("the property's source = %q", p.DataSource)
	}
	if log := logged.String(); strings.Count(log, "merger-related filings stored") != 1 || !strings.Contains(log, "count=3") {
		t.Errorf("log = %s", log)
	}
}

func TestMergerFilingsWithinTheLimits(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	rules := loadMergerRules()
	since := now.AddDate(-rules.YearsBack, 0, 0)

	// The first day of the window counts, the day before does not.
	got := mergerFilings(acmeSubmissions(
		filing{"S-4", since.Format(time.DateOnly), ""},
		filing{"S-4", since.AddDate(0, 0, -1).Format(time.DateOnly), ""}), now)
	if len(got) != 1 || got[0].Date != since.Format(time.DateOnly) {
		t.Errorf("filings at the edge of the window = %+v", got)
	}

	// A run of one form does not push out an older filing of another, and of
	// one form the newest are kept.
	var list []filing
	for i := range 3 * rules.MaxFilings {
		list = append(list, filing{"425", now.AddDate(0, 0, -i).Format(time.DateOnly), ""})
	}
	list = append(list, filing{"DEFM14A", now.AddDate(-1, 0, 0).Format(time.DateOnly), ""})
	got = mergerFilings(acmeSubmissions(list...), now)
	if want := strings.Repeat("425,", rules.MaxPerForm) + "DEFM14A"; forms(got) != want {
		t.Errorf("forms = %s, want %s", forms(got), want)
	}
	if got[0].Date != "2026-12-24" || got[1].Date != "2026-12-23" {
		t.Errorf("the newest are not first: %+v", got[:2])
	}

	// Every form at its limit is still no more than the filer's limit.
	list = nil
	for name, form := range rules.Forms {
		for range rules.MaxPerForm {
			list = append(list, filing{name, "2026-12-01", strings.Join(form.Items, ",")})
		}
	}
	if len(list) <= rules.MaxFilings {
		t.Fatalf("%d filings do not reach the limit of %d", len(list), rules.MaxFilings)
	}
	if got := mergerFilings(acmeSubmissions(list...), now); len(got) != rules.MaxFilings {
		t.Errorf("%d filings, want %d", len(got), rules.MaxFilings)
	}
}

func TestMergerFilingsOfIncompleteLists(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		change func(*submissions)
		want   string
	}{
		{"complete", func(*submissions) {}, "8-K,SC TO-T"},
		{"no filings", func(s *submissions) { *s = submissions{} }, ""},
		// With a form, date or number missing, no entry can be trusted to
		// belong with the others at its place.
		{"a date short", func(s *submissions) { s.Filings.Recent.FilingDate = s.Filings.Recent.FilingDate[:1] }, ""},
		{"no numbers", func(s *submissions) { s.Filings.Recent.AccessionNumber = nil }, ""},
		{"a form short", func(s *submissions) { s.Filings.Recent.Form = s.Filings.Recent.Form[:1] }, ""},
		// Only the 8-K needs its items.
		{"items short", func(s *submissions) { s.Filings.Recent.Items = s.Filings.Recent.Items[:1] }, "SC TO-T"},
		{"no items", func(s *submissions) { s.Filings.Recent.Items = nil }, "SC TO-T"},
		{"a bad date", func(s *submissions) { s.Filings.Recent.FilingDate[0] = "9999" }, "SC TO-T"},
		{"an empty number", func(s *submissions) { s.Filings.Recent.AccessionNumber[1] = "" }, "8-K"},
	} {
		sub := acmeSubmissions(filing{"8-K", "2026-12-01", "2.01,9.01"}, filing{"SC TO-T", "2026-11-01", ""})
		tc.change(sub)
		if got := forms(mergerFilings(sub, now)); got != tc.want {
			t.Errorf("%s: forms = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Form types are matched whole, so listing an amended form would store the
// amendments the rules say are left out.
func TestMergerFormsHoldNoAmendment(t *testing.T) {
	for name := range loadMergerRules().Forms {
		if strings.HasSuffix(name, "/A") {
			t.Errorf("%s is an amendment", name)
		}
	}
}
