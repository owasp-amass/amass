// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package product

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/internal/lens"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
)

// The software identified behind a service is linked from it: the product,
// its release as well when the version is known, and nothing for a product
// the catalog gives no CPE name. Asked again, the same assets are
// reused.
func TestLinkUsed(t *testing.T) {
	sess := plugintest.NewSession(t)
	svc := sess.Asset(t, &oamplat.Service{ID: "www.example.com:tcp:443-0123456789abcdef", Type: "web-service"})
	found := []lens.IdentifiedProduct{
		{Product: "nginx", Vendor: "F5, Inc."},
		{Product: "nginx", Vendor: "F5, Inc.", Version: "1.24.0"},
		{Product: "jQuery", Vendor: "OpenJS Foundation", Version: "3.6.0"},
		{Product: "PHP", Vendor: "The PHP Group"},
		{Product: "Example CMS", Version: "4.2"},
	}
	// the service leads to each product, and to its release when one is known
	want := []string{"cpe:2.3:a:f5:nginx", "cpe:2.3:a:jquery:jquery", "cpe:2.3:a:php:php", "jQuery 3.6.0",
		"nginx 1.24.0"}

	ctx := context.Background()
	for range 2 {
		linked, ents := LinkUsed(sess, svc, found, src)
		if linked != 3 || len(ents) < linked {
			t.Fatalf("linked %d products with %d assets, want 3", linked, len(ents))
		}

		edges, err := sess.DB().OutgoingEdges(ctx, svc, time.Time{}, usedRelation)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, edge := range edges {
			to, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, to.Asset.Key())
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("the service uses %v, want %v", got, want)
		}

		// a release never stands alone: its Product is stored under the
		// CPE name and holds the release, and the Product its maker
		for _, edge := range edges {
			to, _ := sess.DB().FindEntityById(ctx, edge.ToEntity.ID)
			rel, ok := to.Asset.(*oamplat.ProductRelease)
			if !ok {
				continue
			}
			in, _ := sess.DB().IncomingEdges(ctx, to, time.Time{}, "release")
			if len(in) != 1 {
				t.Fatalf("%s is the release of %d products, want 1", rel.Name, len(in))
			}
			from, err := sess.DB().FindEntityById(ctx, in[0].FromEntity.ID)
			if err != nil {
				t.Fatal(err)
			}
			p, ok := from.Asset.(*oamplat.Product)
			if !ok || !strings.HasPrefix(p.ID, "cpe:2.3:a:") || !strings.HasPrefix(rel.Name, p.Name+" ") {
				t.Errorf("%s is the release of %+v", rel.Name, from.Asset)
			}
			if makers, _ := sess.DB().OutgoingEdges(ctx, from, time.Time{}, "manufacturer"); len(makers) != 1 {
				t.Errorf("%s has %d manufacturers, want 1", p.Name, len(makers))
			}
		}
	}

	if linked, ents := LinkUsed(sess, svc, nil, src); linked != 0 || len(ents) != 0 {
		t.Errorf("nothing identified linked %d products", linked)
	}
}

// What is identified as part of a larger product is stored as that product,
// under its CPE name and without a version, once however many signs of it
// were found; what names no product to be stored as is not stored.
func TestLinkUsedStoresTheLargerProduct(t *testing.T) {
	sess := plugintest.NewSession(t)
	svc := sess.Asset(t, &oamplat.Service{ID: "vpn.example.com:tcp:443-0123456789abcdef", Type: "web-service"})
	found := []lens.IdentifiedProduct{
		{Product: "GlobalProtect", Vendor: "Palo Alto Networks", StoredAs: "PAN-OS"},
		// the runtime's version is not the framework's release
		{Product: "ASP.NET", Vendor: "Microsoft Corporation", Version: "4.0.30319", StoredAs: ".NET Framework"},
		{Product: "Outlook on the web", Vendor: "Microsoft Corporation", StoredAs: "Microsoft Exchange Server"},
		{Product: "Microsoft Exchange Server", Vendor: "Microsoft Corporation"},
		{Product: "SonicWall", Vendor: "SonicWall"},
	}
	want := []string{"cpe:2.3:a:microsoft:.net_framework", "cpe:2.3:a:microsoft:exchange_server",
		"cpe:2.3:o:paloaltonetworks:pan-os"}

	ctx := context.Background()
	for range 2 {
		if linked, _ := LinkUsed(sess, svc, found, src); linked != 3 {
			t.Fatalf("linked %d products, want 3", linked)
		}
		edges, err := sess.DB().OutgoingEdges(ctx, svc, time.Time{}, usedRelation)
		if err != nil {
			t.Fatal(err)
		}
		var got, names []string
		for _, edge := range edges {
			to, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, to.Asset.Key())
			if p, ok := to.Asset.(*oamplat.Product); ok {
				names = append(names, p.Name)
			} else {
				t.Errorf("%s was stored, and no release is known", to.Asset.Key())
			}
		}
		slices.Sort(got)
		slices.Sort(names)
		if !slices.Equal(got, want) {
			t.Fatalf("the service uses %v, want %v", got, want)
		}
		// each is named as the vulnerability data names it
		if !slices.Equal(names, []string{".NET Framework", "Microsoft Exchange Server", "PAN-OS"}) {
			t.Errorf("the products are named %v", names)
		}
	}
}
