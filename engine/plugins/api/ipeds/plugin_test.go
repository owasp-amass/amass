// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ipeds

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

const directoryCSV = "\xef\xbb\xbfUNITID,INSTNM,IALIAS,EIN,UEIS,OPEID,WEBADDR,ATHURL,CYACTIVE,CLOSEDAT,F1SYSTYP,F1SYSNAM,F1SYSCOD\r\n" +
	`100001,Acme University,Acme U|AU|Acme,990000001,acmeuei12345,00999900,www.acme.edu/,https://acmeathletics.com,1,-2,1,Acme University System,9001` + "\r\n" +
	`100002,Example College,,990000002,,,www.example.edu,,1,-2,2,-2,-2` + "\r\n" +
	`100003,Example College,,990000003,,,www.example-two.edu,,1,-2,2,-2,-2` + "\r\n" +
	`100004,Acme Institute,,990000004,,,www.acme-institute.edu,,1,2024-06-30,2,-2,-2` + "\r\n"

func directoryZip(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create("hd2025.csv")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, directoryCSV)
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestDirectoryLookup(t *testing.T) {
	d, err := readDirectory(directoryZip(t), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	in := d.lookup("acme university")
	if in == nil || in.Identifiers["ipeds_unitid"] != "100001" || in.SystemName != "Acme University System" ||
		len(in.URLs) != 2 || in.URLs[0] != "https://www.acme.edu/" {
		t.Fatalf("Acme University = %+v", in)
	}
	// the athletics page is an office's page; the home page is not marked
	if in.Pages[in.URLs[1]] != "athletics page" || in.Pages[in.URLs[0]] != "" {
		t.Errorf("pages = %v", in.Pages)
	}
	if d.lookup("Acme U") != in {
		t.Error("the alias does not name the institution")
	}
	if d.lookup("AU") != nil || d.lookup("Acme") != nil {
		t.Error("a one-word alias names an institution")
	}
	if d.lookup("Example College") != nil {
		t.Error("a name two institutions share named one")
	}
	if d.lookup("Acme Institute") != nil {
		t.Error("a closed institution was kept")
	}
}

// The institution's identifiers, websites and system are stored, and the
// system is dispatched; the directory is read from the copy the collector
// keeps.
func TestIPEDSStoresTheInstitution(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	p := NewIPEDS().(*ipeds)
	p.dir = t.TempDir()
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	p.now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	if err := os.WriteFile(filepath.Join(p.dir, "HD2025.zip"), directoryZip(t), 0o600); err != nil {
		t.Fatal(err)
	}

	orgent := sess.Asset(t, &oamorg.Organization{ID: "acme:test", Name: "Acme University"})
	d := &plugintest.Dispatcher{}
	if err := p.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: d}, "IPEDS-Handler"); err != nil {
		t.Fatal(err)
	}

	for idType, v := range map[string]string{"ipeds_unitid": "100001", "EIN": "99-0000001", "uei": "ACMEUEI12345",
		"opeid": "00999900"} {
		if o, err := org.FindOrgByIdentifier(sess, idType, v, p.source); err != nil || o == nil || o.ID != orgent.ID {
			t.Errorf("%s %s was not stored for the institution: %v", idType, v, err)
		}
	}
	for _, host := range []string{"www.acme.edu", "acmeathletics.com"} {
		ents, err := sess.DB().FindEntitiesByContent(sess.Ctx(), oam.FQDN, time.Time{}, 1,
			dbt.ContentFilters{"name": host})
		if err != nil || len(ents) != 1 {
			t.Errorf("the website host %s was not stored: %v", host, err)
		}
	}
	// the office's page is marked on its website relation, the home page not
	sites, _ := sess.DB().OutgoingEdges(context.Background(), orgent, time.Time{}, "website")
	marked := map[string]string{}
	for _, se := range sites {
		to, err := sess.DB().FindEntityById(context.Background(), se.ToEntity.ID)
		if err != nil {
			continue
		}
		u, _ := to.Asset.(*oamurl.URL)
		tags, _ := sess.DB().FindEdgeTags(context.Background(), se, time.Time{})
		for _, tag := range tags {
			if sp, ok := tag.Property.(*oamgen.SimpleProperty); ok && sp.PropertyName == org.WebsitePageProperty &&
				u != nil {
				marked[u.Host] = sp.PropertyValue
			}
		}
	}
	if len(sites) != 2 || marked["acmeathletics.com"] != "athletics page" || marked["www.acme.edu"] != "" {
		t.Errorf("website pages marked = %v of %d websites", marked, len(sites))
	}
	edges, _ := sess.DB().IncomingEdges(context.Background(), orgent, time.Time{}, "subsidiary")
	if len(edges) != 1 {
		t.Errorf("the system was not stored as the institution's parent: %v", edges)
	}
	if len(d.Events()) != 1 {
		t.Errorf("dispatched %d events, want the system", len(d.Events()))
	}
	if len(sess.Web().Requests()) != 0 {
		t.Errorf("the fresh copy was downloaded again: %v", sess.Web().Requests())
	}
}
