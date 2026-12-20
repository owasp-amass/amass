// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// LensApps asks for the mobile apps of a domain or organization: the apps
// its sites declare in their app-association files and the apps a store
// lists it as making, with each app's name, maker and latest release. The
// answer is built in Go from stored assets; nothing is fetched.
const LensApps = "apps"

var appsLens = SubjectLens{
	Name:    LensApps,
	Command: "apps",
	Description: "List the mobile apps of a domain or organization: the Apple and Android apps its sites " +
		"declare and the apps a store lists it as making, with each app's name, maker and latest release. " +
		"Read-only",
	Examples: []string{"What mobile apps does <organization> publish?",
		"Which apps do <domain>'s sites declare?",
		"What is the latest release of <organization>'s app?"},
	Find: func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error) {
		return FindApps(ctx, g, schema, root, opts.Limits)
	},
}

// AppEntry is one mobile app of the subject.
type AppEntry struct {
	// Store is the app's platform (the fingerprint type: apple_app or
	// android_app), and ID its app ID or package name.
	Store string `json:"store"`
	ID    string `json:"id"`
	// Name, Category and Maker are what a store lists, when its product is
	// stored; Release and Released are its latest stored release.
	Name     string `json:"name,omitempty"`
	Category string `json:"category,omitempty"`
	Maker    string `json:"maker,omitempty"`
	Release  string `json:"release,omitempty"`
	Released string `json:"released,omitempty"`
	// Sites are the hosts whose app-association or manifest files declare
	// the app.
	Sites []string `json:"sites,omitempty"`
}

// AppsReport is the result of the apps lens.
type AppsReport struct {
	lensBase
	Apps []AppEntry `json:"apps"`
}

// appStores are the fingerprint types that name a mobile app.
var appStores = map[string]bool{fingerprint.AppleApp: true, fingerprint.AndroidApp: true}

// FindApps lists the mobile apps of a domain or organization. It reads only.
func FindApps(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (AppsReport, error) {
	g = graph.Cached(g)
	var out AppsReport
	s, err := newScope(ctx, g, schema, root, limits, LensApps)
	if err != nil {
		return out, err
	}

	apps := map[string]*AppEntry{}
	productType := semantics.AppStoreCatalog().ProductType
	for _, id := range s.order {
		if s.spent() {
			break
		}
		a := s.owned[id]
		switch {
		case a.Type == "URL":
			if err := s.declaredApps(a, apps); err != nil {
				return out, err
			}
		case a.Type == "Product" && graph.ContentString(a, "product_type") == productType:
			if err := s.listedApp(a, apps); err != nil {
				return out, err
			}
		}
	}

	out.Apps = make([]AppEntry, 0, len(apps))
	for _, e := range apps {
		sort.Strings(e.Sites)
		out.Apps = append(out.Apps, *e)
	}
	sort.Slice(out.Apps, func(i, j int) bool {
		if out.Apps[i].Store != out.Apps[j].Store {
			return out.Apps[i].Store < out.Apps[j].Store
		}
		return out.Apps[i].ID < out.Apps[j].ID
	})
	out.lensBase = s.base()
	return out, nil
}

// declaredApps adds the apps a URL's file declares (its app fingerprints),
// and what a store lists for each.
func (s *scope) declaredApps(u graph.Asset, apps map[string]*AppEntry) error {
	steps, err := s.w.steps(u)
	if err != nil {
		return err
	}
	for _, st := range steps {
		if !st.forward || st.other.Type != "Identifier" || !appStores[graph.ContentString(st.other, "id_type")] {
			continue
		}
		e, err := s.appEntry(st.other, apps)
		if err != nil {
			return err
		}
		if host := webHost(urlRaw(u)); host != "" {
			graph.AddUnique(&e.Sites, host)
		}
	}
	return nil
}

// listedApp adds an app a store lists the subject as making.
func (s *scope) listedApp(p graph.Asset, apps map[string]*AppEntry) error {
	steps, err := s.w.steps(p)
	if err != nil {
		return err
	}
	for _, st := range steps {
		if st.forward && st.edge.Label == "id" && st.other.Type == "Identifier" &&
			appStores[graph.ContentString(st.other, "id_type")] {
			_, err := s.appEntry(st.other, apps)
			return err
		}
	}
	return nil
}

// appEntry returns the entry of an app identifier, filling it from the store
// product that names it the first time.
func (s *scope) appEntry(ident graph.Asset, apps map[string]*AppEntry) (*AppEntry, error) {
	if e, ok := apps[ident.ID]; ok {
		return e, nil
	}
	e := &AppEntry{Store: graph.ContentString(ident, "id_type"), ID: graph.ContentString(ident, "id")}
	if e.ID == "" {
		e.ID = graph.AssetLabel(ident)
	}
	apps[ident.ID] = e

	steps, err := s.w.steps(ident)
	if err != nil {
		return e, err
	}
	for _, st := range steps {
		if !st.forward && st.edge.Label == "id" && st.other.Type == "Product" {
			return e, s.fillApp(e, st.other)
		}
	}
	return e, nil
}

// fillApp copies a store product's name, category, maker and latest
// release into an app's entry.
func (s *scope) fillApp(e *AppEntry, p graph.Asset) error {
	e.Name = graph.ContentString(p, "product_name")
	e.Category = graph.ContentString(p, "category")
	steps, err := s.w.steps(p)
	if err != nil {
		return err
	}
	for _, st := range steps {
		if !st.forward {
			continue
		}
		switch {
		case st.edge.Label == "manufacturer" && st.other.Type == "Organization":
			e.Maker = graph.AssetLabel(st.other)
		case st.edge.Label == "release" && st.other.Type == "ProductRelease":
			// release dates are ISO 8601, so the latest sorts last
			if day := graph.ContentString(st.other, "release_date"); e.Release == "" || day > e.Released {
				e.Release, e.Released = graph.ContentString(st.other, "name"), day
			}
		}
	}
	return nil
}

// Text implements Report.
func (r AppsReport) Text() string {
	var b strings.Builder
	subject := graph.AssetLabel(r.Root)
	if len(r.Owners) > 0 {
		subject += " and " + strings.Join(r.Owners, ", ")
	}
	fmt.Fprintf(&b, "Mobile apps of %s: %d app(s) (%d reads).\n", subject, len(r.Apps), r.Reads)
	if len(r.Apps) == 0 {
		b.WriteString("\nNo app is declared by its sites or listed as made by it.\n")
		return b.String()
	}

	b.WriteString("\n")
	for _, a := range r.Apps {
		fmt.Fprintf(&b, "  %s %s", appStoreName(a.Store), a.ID)
		if a.Name != "" {
			fmt.Fprintf(&b, ": %s", a.Name)
		}
		if a.Maker != "" {
			fmt.Fprintf(&b, ", by %s", a.Maker)
		}
		if a.Release != "" {
			fmt.Fprintf(&b, "; latest release %s", a.Release)
			if a.Released != "" {
				day, _, _ := strings.Cut(a.Released, "T")
				fmt.Fprintf(&b, " (%s)", day)
			}
		}
		if len(a.Sites) > 0 {
			fmt.Fprintf(&b, "; declared by %s", strings.Join(a.Sites, ", "))
		}
		b.WriteString("\n")
	}
	b.WriteString("\nThese are stored apps and store listings, not a live lookup." + r.partialNote() + "\n")
	return b.String()
}

// appStoreName names an app's platform for people.
func appStoreName(store string) string {
	switch store {
	case fingerprint.AppleApp:
		return "Apple app"
	case fingerprint.AndroidApp:
		return "Android app"
	}
	return store
}

// Facts implements Report.
func (r AppsReport) Facts() []string {
	out := make([]string, 0, len(r.Apps))
	for _, a := range r.Apps {
		fact := a.Store + " " + a.ID
		if a.Name != "" {
			fact += " (" + a.Name + ")"
		}
		out = append(out, fact)
	}
	return out
}
