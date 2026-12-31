// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/fingerprint"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// A part of an organization often has its own site, or its own pages on the
// organization's: a library, a school, a plant. The documents there state
// the parts of that part, and name neither it nor the organization. The
// title of the site's home page, or of the pages the document is kept
// under, says whose they are ("Example Libraries - Example University"), so
// a unit such a document names is proposed under that part.

// UnitParent is the part of an organization a unit belongs to, when it is
// not the organization itself.
type UnitParent struct {
	// ID is the stored organization's; empty for a part no source has
	// stored, which is created with the unit under Key.
	ID   string `json:"id,omitempty"`
	Key  string `json:"key,omitempty"`
	Name string `json:"name"`
	// Why says what named it.
	Why string `json:"why,omitempty"`
}

// Asset is the parent as an asset, stored or to be created.
func (u UnitParent) Asset() graph.Asset {
	return graph.Asset{ID: u.ID, Type: "Organization", Key: u.Key,
		Content: map[string]any{"unique_id": u.Key, "name": u.Name}}
}

// UnitParentOf is a stored organization as the parent of a unit.
func UnitParentOf(org graph.Asset, why string) *UnitParent {
	return &UnitParent{ID: org.ID, Key: org.Key, Name: graph.AssetLabel(org), Why: why}
}

// SameUnitName reports whether two names of parts are written alike, but
// for their case and spaces.
func SameUnitName(a, b string) bool { return docFold(a) == docFold(b) }

// titleSeparator divides the names a page's title joins.
var titleSeparator = regexp.MustCompile(`\s*[|»·•]\s*|\s+[-–—]\s+|\s*::?\s+`)

// maxUnitNameWords bounds the words of a title that can be a name.
const maxUnitNameWords = 8

// unitInTitle is the one part of an organization a page's title names,
// where the title also names the organization or names nothing else; empty
// when it names none, or more than one. names are the organization's, and
// domain its registered domain.
func unitInTitle(title string, names []string, domain string) string {
	segments := titleSeparator.Split(strings.TrimSpace(title), -1)
	rules := loadFamilyRules()
	unit, publisher := "", false
	for _, s := range segments {
		s = strings.Join(strings.Fields(s), " ")
		switch {
		case s == "":
		case namesPart(s, names, rules):
			if unit != "" && !SameUnitName(unit, s) {
				return ""
			}
			unit = s
		case titleNamesPublisher(s, names, domain):
			publisher = true
		}
	}
	if !publisher && len(segments) > 1 {
		return ""
	}
	return unit
}

// namesPart reports whether a phrase reads as the name of a part of the
// organization with the names: it has a department's or a building's word,
// is no piece of the organization's name, and names no separate
// organization beside it, such as its foundation.
func namesPart(phrase string, names []string, rules familyRules) bool {
	words := strings.Fields(phrase)
	if len(words) > maxUnitNameWords {
		return false
	}
	// "its" is a department's name only in capitals
	words = slices.DeleteFunc(words, func(w string) bool {
		return len(w) <= 3 && w != strings.ToUpper(w) && slices.Contains(rules.DepartmentWords, strings.ToLower(w))
	})
	key := semantics.OrgNameKey(strings.Join(words, " "))
	if key == "" || !hasPartWord(key, rules) {
		return false
	}
	return !slices.ContainsFunc(names, func(n string) bool {
		name := semantics.OrgNameKey(n)
		return hasPhrase(name, []string{key}) || affiliateOf(key, name, rules)
	})
}

// titleNamesPublisher reports whether a phrase of a title on the organization's
// own site names the organization: every distinctive word of it is one of
// the organization's, or it is written like its domain ("UExample").
func titleNamesPublisher(phrase string, names []string, domain string) bool {
	if label, _, _ := strings.Cut(domain, "."); len(label) >= 3 && !strings.Contains(phrase, " ") &&
		strings.Contains(strings.ToLower(phrase), label) {
		return true
	}
	words := distinctiveWords(phrase)
	for _, n := range names {
		theirs := distinctiveWords(n)
		all := len(words) > 0
		for w := range words {
			all = all && theirs[w]
		}
		if all {
			return true
		}
	}
	return false
}

// siteUnits finds the parts of the publisher whose sites documents are on.
type siteUnits struct {
	ctx       context.Context
	g         docRelationGraph
	publisher graph.Asset
	names     []string
	// titled caches the part each page's title names, by the page's URL,
	// and below the organizations stored below the publisher
	titled map[string]*UnitParent
	below  []GroupMember
	read   bool
}

func newSiteUnits(ctx context.Context, g docRelationGraph, publisher graph.Asset) (*siteUnits, error) {
	s := &siteUnits{ctx: ctx, g: g, publisher: publisher, titled: map[string]*UnitParent{}}
	if publisher.ID == "" {
		return s, nil
	}
	s.names = append(s.names, graph.AssetLabel(publisher))
	for _, f := range []string{"name", "legal_name"} {
		if n := graph.ContentString(publisher, f); n != "" {
			s.names = append(s.names, n)
		}
	}
	ids, err := g.Edges(ctx, publisher.ID, "out", "id", time.Time{})
	if err != nil {
		return nil, err
	}
	for _, e := range ids {
		a, err := g.GetAsset(ctx, e.ToID)
		if err != nil {
			return nil, err
		}
		if t := graph.ContentString(a, "id_type"); t == "org_name" || t == "legal_name" {
			s.names = append(s.names, graph.ContentString(a, "id"))
		}
	}
	return s, nil
}

// of is the part of the publisher whose site or pages the document at raw
// is on, by the title nearest to it, and the document's host; nil when no
// stored title names one.
func (s *siteUnits) of(raw string) (*UnitParent, string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || s.publisher.ID == "" {
		return nil, "", nil
	}
	host := strings.ToLower(u.Hostname())
	for dir := u.EscapedPath(); dir != ""; {
		i := strings.LastIndexByte(strings.TrimSuffix(dir, "/"), '/')
		if i < 0 {
			break
		}
		dir = dir[:i+1]
		page := u.Scheme + "://" + u.Host + dir
		unit, ok := s.titled[page]
		if !ok {
			if unit, err = s.unitAt(page, host); err != nil {
				return nil, host, err
			}
			s.titled[page] = unit
		}
		if unit != nil {
			return unit, host, nil
		}
		if dir == "/" {
			break
		}
	}
	return nil, host, nil
}

// unitAt is the part a stored page's title names, nil without one.
func (s *siteUnits) unitAt(page, host string) (*UnitParent, error) {
	title, err := s.titleOf(page)
	if err != nil || title == "" {
		return nil, err
	}
	name := unitInTitle(title, s.names, graph.RegisteredDomain(host))
	if name == "" {
		return nil, nil
	}
	why := fmt.Sprintf("the document is on the pages at %s, titled %q", page, title)
	if err := s.readBelow(); err != nil {
		return nil, err
	}
	for _, m := range s.below {
		if m.Depth > 0 && SameUnitName(name, graph.AssetLabel(m.Organization)) {
			return UnitParentOf(m.Organization, why), nil
		}
	}
	return &UnitParent{Key: UnitKey(s.publisher, name), Name: name, Why: why}, nil
}

// titleOf is the title stored for a page, empty without one.
func (s *siteUnits) titleOf(page string) (string, error) {
	for _, value := range slices.Compact([]string{page, strings.TrimSuffix(page, "/")}) {
		res, err := s.g.ResolveAsset(s.ctx, graph.AssetSelector{Type: "URL", Field: "url", Value: value}, 2)
		// a repository that cannot look a URL up has no title to give
		if err != nil || len(res.Candidates) != 1 {
			continue
		}
		edges, err := s.g.Edges(s.ctx, res.Candidates[0].Asset.ID, "out", "", time.Time{})
		if err != nil {
			return "", err
		}
		for _, e := range edges {
			switch e.Label {
			case "fingerprint":
				a, err := s.g.GetAsset(s.ctx, e.ToID)
				if err != nil {
					return "", err
				}
				if graph.ContentString(a, "id_type") == fingerprint.Title {
					return graph.ContentString(a, "id"), nil
				}
			case "file":
				ev, err := s.g.Evidence(s.ctx, e.ToID, allEvidence)
				if err != nil {
					return "", err
				}
				if titles := propertyValues(ev, semantics.PageTitleProperty); len(titles) > 0 {
					return titles[0], nil
				}
			}
		}
	}
	return "", nil
}

func (s *siteUnits) readBelow() error {
	if s.read {
		return nil
	}
	var err error
	s.below, err = OrganizationsBelow(s.ctx, s.g, s.publisher)
	s.read = err == nil
	return err
}

// stored reports whether a unit of the name is stored under the publisher
// or under the part already.
func (s *siteUnits) stored(name string, under UnitParent) (bool, error) {
	if err := s.readBelow(); err != nil {
		return false, err
	}
	return slices.ContainsFunc(s.below, func(m GroupMember) bool {
		return (m.ParentID == s.publisher.ID || under.ID != "" && m.ParentID == under.ID) &&
			SameUnitName(name, graph.AssetLabel(m.Organization))
	}), nil
}
