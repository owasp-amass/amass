// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package navigator writes a subject's findings as a layer of the MITRE
// ATT&CK Navigator (layer format 4.5): the techniques that what was
// found opens up, each scored by its most severe finding and annotated
// with the findings and the assets they are about. It is a view of
// findings, not of anything done: nothing was attacked.
//
// An entry names its technique and no tactic, so that the Navigator
// shows it under every tactic the technique belongs to in the version of
// ATT&CK it has loaded: tactics are renamed and techniques moved from
// one version to the next, and an entry under a tactic its technique no
// longer belongs to is not shown at all.
package navigator

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// The layer format written, and the Navigator it is written for: format
// 4.5 is read from 4.9.0 on, and MITRE's own tools expect a 5.
const (
	layerVersion     = "4.5"
	navigatorVersion = "5.0.0"
)

// maxNamed is the most assets a comment names for one kind of finding;
// the rest are counted.
const maxNamed = 10

// severities are the severities, least severe first: a technique's score
// is the place of its most severe finding, from 1.
var severities = []string{export.SeverityInfo, export.SeverityLow, export.SeverityMedium, export.SeverityHigh}

// colors are the colors of the scores, least severe first.
var colors = []string{"#ffe766", "#ffc04d", "#ff9a3c", "#ff6666"}

// Options say what a layer is about.
type Options struct {
	Subject, SubjectType string
	At                   time.Time
	// Scope names the engagement the findings were held to, when they
	// were.
	Scope string
}

// Layer is a layer to write.
type Layer struct {
	doc layer
}

type layer struct {
	Name        string      `json:"name"`
	Versions    versions    `json:"versions"`
	Domain      string      `json:"domain"`
	Description string      `json:"description"`
	Sorting     int         `json:"sorting"`
	Layout      layout      `json:"layout"`
	HideOff     bool        `json:"hideDisabled"`
	Techniques  []technique `json:"techniques"`
	Gradient    gradient    `json:"gradient"`
	Legend      []legend    `json:"legendItems"`
	Metadata    []metadata  `json:"metadata"`
}

type versions struct {
	Navigator string `json:"navigator"`
	Layer     string `json:"layer"`
}

type layout struct {
	Layout   string `json:"layout"`
	ShowID   bool   `json:"showID"`
	ShowName bool   `json:"showName"`
	Expanded string `json:"expandedSubtechniques"`
}

type technique struct {
	ID       string     `json:"techniqueID"`
	Score    int        `json:"score"`
	Comment  string     `json:"comment"`
	Enabled  bool       `json:"enabled"`
	Metadata []metadata `json:"metadata"`
}

type gradient struct {
	Colors []string `json:"colors"`
	Min    int      `json:"minValue"`
	Max    int      `json:"maxValue"`
}

type legend struct {
	Label string `json:"label"`
	Color string `json:"color"`
}

type metadata struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// cases are the findings of one kind that use a technique.
type cases struct {
	title, severity string
	assets          []string
	seen            map[string]bool
	unnamed         int
}

// Build makes the layer of the findings: an entry for each technique a
// finding's attack step uses. A finding with no technique adds nothing,
// and an asset that is never named is counted.
func Build(findings []export.Finding, opt Options) Layer {
	found := map[string]map[string]*cases{}
	named := export.Identify(opt.SubjectType, opt.Subject, findings)
	for i, f := range findings {
		for _, id := range f.Techniques {
			if !isTechnique(id) {
				continue
			}
			if found[id] == nil {
				found[id] = map[string]*cases{}
			}
			kind := f.Lens + "/" + f.Kind + "/" + f.Severity
			c := found[id][kind]
			if c == nil {
				c = &cases{title: f.Title, severity: f.Severity, seen: map[string]bool{}}
				found[id][kind] = c
			}
			switch asset := named[i].Asset; {
			case asset == "":
				c.unnamed += max(f.Count, 1)
			case !c.seen[asset]:
				c.seen[asset] = true
				c.assets = append(c.assets, asset)
				c.unnamed += f.Count
			}
		}
	}

	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	at := opt.At.UTC().Format(time.RFC3339)
	doc := layer{
		Name:     "OWASP Amass: " + opt.Subject,
		Versions: versions{Navigator: navigatorVersion, Layer: layerVersion},
		Domain:   "enterprise-attack",
		Description: fmt.Sprintf("The ATT&CK techniques that what OWASP Amass found for %s opens up, as of %s. A "+
			"technique's score is its most severe finding: 4 high, 3 medium, 2 low, 1 info. Nothing was attacked: "+
			"this is what an attacker could do with what was found.", opt.Subject, at),
		Sorting:    3,
		Layout:     layout{Layout: "side", ShowID: true, ShowName: true, Expanded: "annotated"},
		Techniques: []technique{},
		Gradient:   gradient{Colors: colors, Min: 1, Max: len(severities)},
		Metadata:   []metadata{{Name: "Subject", Value: opt.Subject}, {Name: "Written", Value: at}},
	}
	if opt.Scope != "" {
		doc.Metadata = append(doc.Metadata, metadata{Name: "Scope", Value: opt.Scope})
	}
	for i := len(severities) - 1; i >= 0; i-- {
		doc.Legend = append(doc.Legend, legend{Label: strings.ToUpper(severities[i][:1]) + severities[i][1:],
			Color: colors[i]})
	}
	for _, id := range ids {
		doc.Techniques = append(doc.Techniques, entry(id, found[id]))
	}
	return Layer{doc: doc}
}

// entry is a technique's entry: its score, and in its comment a line for
// each kind of finding, the most severe first.
func entry(id string, kinds map[string]*cases) technique {
	list := make([]*cases, 0, len(kinds))
	for _, c := range kinds {
		sort.Strings(c.assets)
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool {
		if a, b := score(list[i].severity), score(list[j].severity); a != b {
			return a > b
		}
		return list[i].title < list[j].title
	})
	t := technique{ID: id, Enabled: true, Score: score(list[0].severity)}
	lines, assets := make([]string, len(list)), 0
	for i, c := range list {
		n := len(c.assets) + c.unnamed
		assets += n
		line := fmt.Sprintf("%s (%s): %d", c.title, c.severity, n)
		if len(c.assets) > 0 {
			shown := c.assets
			if len(shown) > maxNamed {
				shown = shown[:maxNamed]
			}
			line += ": " + strings.Join(shown, ", ")
			if more := n - len(shown); more > 0 {
				line += fmt.Sprintf(", and %d more", more)
			}
		}
		lines[i] = line
	}
	t.Comment = strings.Join(lines, "\n")
	t.Metadata = []metadata{{Name: "Most severe finding", Value: list[0].severity},
		{Name: "Kinds of finding", Value: strconv.Itoa(len(list))}, {Name: "Assets", Value: strconv.Itoa(assets)}}
	return t
}

// score is a severity's score, from 1 for info; a severity that is not
// one scores as info.
func score(severity string) int {
	for i, s := range severities {
		if s == severity {
			return i + 1
		}
	}
	return 1
}

// isTechnique reports whether id is a technique's or a sub-technique's
// (T1190, T1566.001), not a tactic's (TA0008).
func isTechnique(id string) bool {
	return len(id) > 1 && id[0] == 'T' && id[1] >= '0' && id[1] <= '9'
}

// Techniques is how many entries the layer holds.
func (l Layer) Techniques() int { return len(l.doc.Techniques) }

// Write writes the layer.
func (l Layer) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(l.doc)
}
