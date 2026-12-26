// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// shownReports are the reports of the catalog that no registered lens
// gives, with what they are made of.
var shownReports = map[string]any{
	"findings":    struct{ Findings []export.Finding }{},
	"family":      FamilyReport{},
	"third_party": ThirdPartyReport{},
}

// reportTypes is an empty report of every registered lens.
var reportTypes = map[string]any{
	LensSubdomains: SubdomainsReport{}, LensServices: ServicesReport{}, LensNetwork: NetworkReport{},
	LensCloud: CloudReport{}, LensWeb: WebReport{}, LensDocuments: DocumentsReport{}, LensDangling: DanglingReport{},
	LensChanges: ChangesReport{}, LensVulnerable: VulnerableReport{}, LensLookalikes: LookalikeReport{},
	LensCertificates: CertificatesReport{}, LensDomains: DomainsReport{}, LensEmail: EmailReport{},
	LensDisclosure: DisclosureReport{}, LensHeaders: HeadersReport{}, LensExposure: ExposureReport{},
	LensConcentration: ConcentrationReport{}, LensCoverage: CoverageReport{}, LensGeography: GeographyReport{},
	LensIdentifiers: IdentifiersReport{}, LensApps: AppsReport{}, LensAccounts: AccountsReport{},
	LensFunding: FundingReport{}, LensGroupFunding: GroupFundingReport{}, LensContacts: ContactsReport{},
	LensAffiliation: AffiliationReport{}, LensMergers: MergersReport{}, LensCompare: CompareReport{},
}

// everyReport's fields are of the walk, not of the report.
var everyReport = []string{"root", "owners", "footprint", "footprint_types", "skipped_urls", "summarized_addresses",
	"reads", "truncated", "reason"}

var timeType, assetType = reflect.TypeFor[time.Time](), reflect.TypeFor[graph.Asset]()

// fields lists the dotted names of what a report's type holds: those at
// the top, and those of a list's items.
func fields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if f.Anonymous && name == "" {
			for k, v := range fields(f.Type) {
				out[k] = v
			}
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		out[name] = f.Type
	}
	return out
}

// fill gives every field of a value something to show.
func fill(v reflect.Value) {
	switch v.Type() {
	case timeType:
		v.Set(reflect.ValueOf(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))
		return
	case assetType:
		v.Set(reflect.ValueOf(graph.Asset{ID: "7", Type: "Organization", Key: "Acme"}))
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString("high")
	case reflect.Int, reflect.Int64:
		v.SetInt(3)
	case reflect.Float64:
		v.SetFloat(0.5)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		k, x := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(k)
		fill(x)
		v.SetMapIndex(k, x)
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Field(i); f.CanSet() {
				fill(f)
			}
		}
	}
}

// Every lens has a place in the catalog, every part of its report is shown
// or left out by name, and every number, table and column is there.
func TestReportTablesShowWhatTheLensesGive(t *testing.T) {
	for _, l := range SubjectLenses() {
		_, typed := reportTypes[l.Name]
		if in := slices.ContainsFunc(ReportRules(), func(r ReportRule) bool { return r.Lens == l.Name }); l.Name !=
			LensReport && (!in || !typed) {
			t.Errorf("report_tables.json or this test lacks the lens %s", l.Name)
		}
	}

	for _, rule := range ReportRules() {
		report, ok := reportTypes[rule.Lens]
		if !ok {
			if report, ok = shownReports[rule.Lens]; !ok {
				t.Errorf("%s: no lens gives it", rule.Lens)
				continue
			}
		}
		placed := map[string]bool{}
		for _, p := range slices.Concat(everyReport, rule.LeftOut) {
			placed[p] = true
		}
		for _, n := range rule.Numbers {
			placed[n.Path] = true
		}
		tables := map[string]reportTableRule{}
		for _, table := range rule.Tables {
			tables[table.Path] = table
			for _, c := range table.Columns {
				for _, p := range []string{c.Path, c.ID} {
					placed[table.Path+"."+p] = true
				}
			}
		}

		top := fields(reflect.TypeOf(report))
		for name, typ := range top {
			table, isTable := tables[name]
			if !isTable {
				if !placed[name] && !slices.ContainsFunc(rule.LeftOut, func(p string) bool { return p == name }) {
					t.Errorf("%s: %s is neither shown nor left out", rule.Lens, name)
				}
				continue
			}
			if typ.Kind() != reflect.Slice || typ.Elem().Kind() != reflect.Struct || typ.Elem() == assetType {
				continue // a list of plain values, or a map
			}
			for sub := range fields(typ.Elem()) {
				if !placed[table.Path+"."+sub] {
					t.Errorf("%s: %s.%s is neither shown nor left out", rule.Lens, name, sub)
				}
			}
		}
		for _, p := range rule.LeftOut {
			first, _, _ := strings.Cut(p, ".")
			if _, ok := top[first]; !ok && p != "unread" {
				t.Errorf("%s: left_out names %s, which it does not have", rule.Lens, p)
			}
		}

		full := reflect.New(reflect.TypeOf(report)).Elem()
		fill(full)
		view, err := ViewReport(rule.Lens, lowered(t, rule.Lens, full.Interface()), 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(view.Numbers) != len(rule.Numbers) || len(view.Tables) != len(rule.Tables) || rule.About == "" ||
			rule.Part == "" {
			t.Errorf("%s: %d of %d numbers and %d of %d tables are shown", rule.Lens, len(view.Numbers),
				len(rule.Numbers), len(view.Tables), len(rule.Tables))
			continue
		}
		for i, table := range view.Tables {
			for _, c := range rule.Tables[i].Columns {
				at := slices.IndexFunc(table.Columns, func(x ReportColumn) bool { return x.Path == c.Path })
				if at < 0 {
					t.Errorf("%s: %s has nothing at %s", rule.Lens, table.Title, c.Path)
				} else if (c.ID != "" || c.Kind == "asset") && table.Rows[0].IDs[at] == "" {
					t.Errorf("%s: %s names no asset at %s", rule.Lens, table.Title, c.ID)
				}
			}
		}
	}
}

// lowered writes the findings as the page's request names them.
func lowered(t *testing.T, name string, report any) any {
	if name != "findings" {
		return report
	}
	t.Helper()
	var m map[string]any
	raw, err := json.Marshal(report)
	if err != nil || json.Unmarshal(raw, &m) != nil {
		t.Fatal(err)
	}
	return map[string]any{"findings": m["Findings"]}
}

// The kinds of finding a lens has are all worded.
func TestReportTablesWordEveryKind(t *testing.T) {
	want := map[string][]string{
		LensCertificates: certOrder,
		LensDangling: {DanglingConfirmed, DanglingClaimable, DanglingExpired, DanglingExpiring, DanglingUnresolved,
			DanglingLoop, DanglingStale},
		LensDomains: {DomainZoneTransfer, DomainExpired, DomainExpiring, DomainUnlocked, DomainNoRecord, DomainNoDNSSEC,
			DomainDNSSECWeak},
		LensEmail: {EmailSPFPermissive, EmailSPFManyLookups, EmailNoSPF, EmailParked, EmailNoDMARC, EmailDMARCMonitor,
			EmailDKIMWeak, EmailMTASTSTesting, EmailDMARCPartial, EmailSPFSoftfail, EmailDKIMRevoked},
		LensHeaders: {HeaderInsecureCookie, HeaderLoginUnhardened, HeaderNoHTTPSRedirect, HeaderNoHSTS, HeaderNoCSP,
			HeaderNoFrameGuard, HeaderNoSniffGuard, HeaderOffSiteRedirect, HeaderUnpinnedScript, HeaderFormOffSite,
			HeaderFormPlaintext},
		LensDisclosure:    {DisclosureExpired},
		LensConcentration: {ConcentrationSingle, ConcentrationDominant, ConcentrationDiverse, ConcentrationOwn, ConcentrationFew},
		"family":          {FamilySame, FamilyDepartment, FamilyAffiliate, FamilyOther},
	}
	for _, rule := range ReportRules() {
		worded := map[string]bool{}
		for _, table := range rule.Tables {
			for _, c := range table.Columns {
				for k := range c.Values {
					worded[k] = true
				}
			}
		}
		for _, kind := range want[rule.Lens] {
			if !worded[kind] {
				t.Errorf("%s: %s has no words", rule.Lens, kind)
			}
		}
	}
}

func TestViewReport(t *testing.T) {
	r := VulnerableReport{Truncated: true, Reason: "a read limit was reached", Owners: []string{"Acme"},
		Software: []VulnerableSoftware{{Product: "nginx", Version: "1.2", Endpoints: []string{"198.51.100.7:443"}}},
		Clean:    []string{"a", "b", "c"}}
	raw := `{"cve":"CVE-2020-0001","severity":"low","score":3},{"cve":"CVE-2020-0002","severity":"high","score":8.1}`
	if err := json.Unmarshal([]byte("["+raw+"]"), &r.Software[0].CVEs); err != nil {
		t.Fatal(err)
	}
	v, err := ViewReport(LensVulnerable, r, 2)
	if err != nil || v.Partial != r.Reason || len(v.Tables) != 2 {
		t.Fatalf("%+v, %v", v, err)
	}
	got, _ := json.Marshal(v.Tables[0].Rows[0].Cells)
	if string(got) != `["nginx","1.2",["CVE-2020-0001","CVE-2020-0002"],0,"high",8.1,["198.51.100.7:443"]]` {
		t.Errorf("cells = %s", got)
	}
	if c := v.Tables[1]; len(c.Rows) != 2 || c.Total != 3 {
		t.Errorf("the rows are not bounded: %+v", c)
	}
	if _, err := ViewReport("nothing", r, 2); err == nil {
		t.Error("a report that is not there was given")
	}
}

// The vulnerabilities of one program on one host are one row, with each of
// them and the highest score; what differs otherwise stays apart.
func TestFindingsGatherVulnerabilities(t *testing.T) {
	row := func(asset, severity, cve string, cvss float64) map[string]any {
		return map[string]any{"severity": severity, "title": "CVE", "asset": asset, "asset_id": "s1", "via": "www.acme.example:443",
			"vulnerability": cve, "cvss": cvss}
	}
	report := map[string]any{"findings": []any{row("nginx 1.2", "high", "CVE-2020-0009", 9.8), row("nginx 1.2", "medium", "CVE-2020-0001", 7.1),
		row("nginx 1.2", "medium", "CVE-2020-0002", 7.8), row("php 5", "medium", "CVE-2020-0003", 5),
		row("nginx 1.2", "medium", "CVE-2020-0002", 7.8), map[string]any{"severity": "low", "title": "No HSTS", "asset": "a.example"}}}
	v, err := ViewReport("findings", report, 3)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(v.Tables[0].Rows)
	want := `[{"cells":["high","CVE","nginx 1.2","www.acme.example:443","CVE-2020-0009",9.8],"ids":{"2":"s1"}},` +
		`{"cells":["medium","CVE","nginx 1.2","www.acme.example:443",["CVE-2020-0001","CVE-2020-0002"],7.8],"ids":{"2":"s1"}},` +
		`{"cells":["medium","CVE","php 5","www.acme.example:443","CVE-2020-0003",5],"ids":{"2":"s1"}}]`
	if string(got) != want {
		t.Errorf("rows = %s\nwant   %s", got, want)
	}
	// the bound counts the rows shown
	if v.Tables[0].Total != 4 {
		t.Errorf("total = %d", v.Tables[0].Total)
	}
}

// A column gathers in a way the page knows, and a table folds by columns it
// has.
func TestReportTablesGather(t *testing.T) {
	for _, r := range ReportRules() {
		// a chart draws a table of the report, by columns it has
		has := func(path, column string) bool {
			i := slices.IndexFunc(r.Tables, func(t reportTableRule) bool { return t.Path == path })
			return i >= 0 && (column == "places" && r.Tables[i].Fold != nil ||
				slices.ContainsFunc(r.Tables[i].Columns, func(c ReportColumn) bool { return c.Path == column }))
		}
		for _, c := range r.Charts {
			if !slices.Contains([]string{reportBars, reportShare, reportDates, reportYears, reportCover}, c.Kind) || c.Title == "" ||
				len(c.Label) == 0 {
				t.Errorf("%s: the chart %+v", r.Lens, c)
			}
			for _, column := range append(slices.Clone(c.Label), c.Value, c.Color) {
				if column != "" && !has(c.Table, column) {
					t.Errorf("%s, %s: %s has no column %s", r.Lens, c.Title, c.Table, column)
				}
			}
			if f := c.Filters; f != nil && !has(f.Table, f.Column) {
				t.Errorf("%s, %s: a click narrows %s by %s, which it lacks", r.Lens, c.Title, f.Table, f.Column)
			}
			if (c.Kind == reportDates || c.Kind == reportYears || c.Kind == reportCover) && c.Value == "" ||
				(c.Kind == reportCover) != (c.Of != "") {
				t.Errorf("%s, %s: no value", r.Lens, c.Title)
			}
		}
		for _, table := range r.Tables {
			if f := table.Fold; f != nil {
				for _, path := range slices.Concat(f.By, f.Same, []string{f.Places}) {
					if !slices.ContainsFunc(table.Columns, func(c ReportColumn) bool { return c.Path == path }) {
						t.Errorf("%s folds by %s, which is no column", r.Lens, path)
					}
				}
			}
			for _, c := range table.Columns {
				if c.Gather != "" && c.Gather != gatherList && c.Gather != gatherMost {
					t.Errorf("%s, %s: gather %q", r.Lens, c.Title, c.Gather)
				}
			}
		}
	}
}

// A title names the organization a report is about: the one its domain
// belongs to, or the domain when there is not one.
func TestReportsNameTheOrganization(t *testing.T) {
	r := NetworkReport{Root: graph.Asset{ID: "d", Type: "FQDN", Key: "acme.example"},
		Networks: []OwnNetwork{{CIDR: "198.51.100.0/24", Names: 2}}}
	for want, owners := range map[string][]string{"Acme Corporation": {"Acme Corporation"}, "acme.example": {"One", "Two"}} {
		r.Owners = owners
		v, err := ViewReport(LensNetwork, r, 10)
		if err != nil || v.Tables[0].Title != "Networks of "+want {
			t.Errorf("%v: %+v, %v", owners, v.Tables, err)
		}
	}
}
