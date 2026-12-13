// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package stix

import (
	"errors"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// What a bundle can hold, as -include names it.
const (
	IncludeAll      = "all"
	IncludeAssets   = "assets"
	IncludeFindings = "findings"
)

// Includes lists what -include takes.
func Includes() []string { return []string{IncludeAll, IncludeAssets, IncludeFindings} }

// Producer is the name of the identity every object is made by.
const Producer = "OWASP Amass"

// stampLayout is how STIX writes a time: UTC, to the millisecond.
const stampLayout = "2006-01-02T15:04:05.000Z"

// Input is what a bundle is made from.
type Input struct {
	// Subject is the domain or organization asked about, and SubjectType
	// its type in the Asset Database (FQDN or Organization).
	Subject, SubjectType string
	// Assets are the subject's assets and Findings what was found about
	// it, as amass export inventory and amass export findings give them.
	Assets   []export.Asset
	Findings []export.Finding
	// Origins says which autonomous system announces an address or a
	// network: the number, by the address or the range as written.
	Origins map[string]string
	// Techniques names the ATT&CK techniques the findings cite, by ID,
	// and Tactics gives the tactics each belongs to in ATT&CK, by their
	// names: a technique's own, which need not be the tactic of the
	// attack step that cites it.
	Techniques map[string]string
	Tactics    map[string][]string
}

// Options say how a bundle is made.
type Options struct {
	// At is the time of the export.
	At time.Time
	// TLP is the mark every object carries: white (or clear), green,
	// amber, red or none. Empty is DefaultTLP.
	TLP string
	// Include is what the bundle holds: all, assets or findings. Empty is
	// all.
	Include string
}

// Check refuses a mark or a part that is not one, before anything is read
// for the bundle.
func (o Options) Check() error {
	_, _, err := o.read()
	return err
}

// Reads says which of a subject's assets and findings the bundle is made
// from, so that only those are read.
func (o Options) Reads() (assets, findings bool) {
	_, include, _ := o.read()
	return include != IncludeFindings, include != IncludeAssets
}

// read gives the mark and the part the options name, each the default
// when none is named.
func (o Options) read() (mark, include string, err error) {
	if mark, err = tlp(o.TLP); err != nil {
		return "", "", err
	}
	switch include = strings.ToLower(strings.TrimSpace(o.Include)); include {
	case "":
		include = IncludeAll
	case IncludeAll, IncludeAssets, IncludeFindings:
	default:
		return "", "", errors.New("include " + o.Include + ": use " + strings.Join(Includes(), ", "))
	}
	return mark, include, nil
}

// Build makes the bundle of a subject: its assets as observables and
// infrastructure with how they relate, the organizations they are
// attributed to, and what was found as notes, vulnerabilities and attack
// patterns, gathered in one report. Only organizations are identities: no
// person is written, and an asset of a type with no object here is never
// named. An identifier is derived from what it names, so the same thing
// exported twice is the same object.
func Build(in Input, opt Options) (Bundle, error) {
	mark, include, err := opt.read()
	if err != nil {
		return Bundle{}, err
	}
	if strings.TrimSpace(in.Subject) == "" {
		return Bundle{}, errors.New("a bundle needs the subject it is about")
	}
	at := opt.At
	if at.IsZero() {
		at = time.Now()
	}

	b := &builder{in: in, stamp: at.UTC().Format(stampLayout), index: map[string]int{}, labels: map[string]string{}}
	if mark != TLPNone {
		m := marking(mark)
		b.marks = []string{m.ID}
		b.objects, b.index[m.ID] = append(b.objects, m), 0
	}
	b.producer = b.put(Object{Type: typeIdentity, ID: derivedID(typeIdentity, "system", Producer), Name: Producer,
		IdentityClass: "system", Description: "Attack surface mapping and asset discovery (owasp.org)."})
	// the report comes before what it gathers, and is filled at the end
	report := b.put(Object{Type: typeReport, ID: derivedID(typeReport, in.SubjectType, strings.ToLower(in.Subject),
		include), Name: "Attack surface of " + in.Subject, Labels: []string{"attack-surface"},
		Published: b.stamp, Description: "What " + Producer + " holds for " + in.Subject + reportHolds[include]})
	first := len(b.objects)

	if include != IncludeFindings {
		for _, a := range in.Assets {
			b.asset(a)
		}
	}
	if include != IncludeAssets {
		for _, f := range in.Findings {
			b.finding(f)
		}
	}

	refs := make([]string, 0, len(b.objects)-first)
	for _, o := range b.objects[first:] {
		refs = append(refs, o.ID)
	}
	if len(refs) == 0 {
		// a report must gather something: with nothing held, the bundle
		// says who made it and no more
		b.objects = b.objects[:first-1]
	} else {
		r := &b.objects[b.index[report]]
		r.ObjectRefs = refs
		// the report is as old as the first asset stored, whenever it is
		// exported
		for _, a := range in.Assets {
			if first := stamp(a.FirstStored); first != "" && first < r.Created && include != IncludeFindings {
				r.Created = first
			}
		}
	}
	return Bundle{Type: typeBundle, ID: derivedID(typeBundle, in.SubjectType, strings.ToLower(in.Subject), include,
		b.stamp), Objects: b.objects}, nil
}

// reportHolds ends the report's description, for what it holds.
var reportHolds = map[string]string{
	IncludeAll:      ": its assets, how they relate, and what was found about them.",
	IncludeAssets:   ": its assets and how they relate.",
	IncludeFindings: ": what was found about it, and the assets that touches.",
}

// builder gathers a bundle's objects, each once.
type builder struct {
	in      Input
	stamp   string
	marks   []string
	objects []Object
	// index is where each object is, by its identifier, and labels the
	// identifier of the object an asset as written became.
	index    map[string]int
	labels   map[string]string
	producer string
	// unnamed counts the findings about an asset that is not named
	unnamed int
}

// put adds an object, or keeps the one already there under its
// identifier: the earlier of the two times it was made, and the labels and
// kill chain phases of both. It returns the identifier.
func (b *builder) put(o Object) string {
	if i, ok := b.index[o.ID]; ok {
		have := &b.objects[i]
		if o.Created != "" && o.Created < have.Created {
			have.Created = o.Created
		}
		if o.FirstSeen != "" && (have.FirstSeen == "" || o.FirstSeen < have.FirstSeen) {
			have.FirstSeen = o.FirstSeen
		}
		if o.LastSeen > have.LastSeen {
			have.LastSeen = o.LastSeen
		}
		for _, l := range o.Labels {
			have.Labels = addOnce(have.Labels, l)
		}
		for _, p := range o.KillChainPhases {
			known := false
			for _, q := range have.KillChainPhases {
				known = known || q == p
			}
			if !known {
				have.KillChainPhases = append(have.KillChainPhases, p)
			}
		}
		return o.ID
	}
	o.SpecVersion, o.ObjectMarkingRefs = SpecVersion, b.marks
	if !observable(o.Type) {
		if o.Created == "" {
			o.Created = b.stamp
		}
		// the first identity put is the producer, which nothing made
		o.Modified, o.CreatedBy = b.stamp, b.producer
		if o.Modified < o.Created {
			o.Modified = o.Created
		}
	}
	b.index[o.ID] = len(b.objects)
	b.objects = append(b.objects, o)
	return o.ID
}

// relate joins two objects, once.
func (b *builder) relate(from, kind, to, description string) {
	if from == "" || to == "" || from == to {
		return
	}
	b.put(Object{Type: typeRelationship, ID: derivedID(typeRelationship, from, kind, to), RelationshipType: kind,
		SourceRef: from, TargetRef: to, Description: description, Created: b.objects[b.index[from]].Created})
}

// addOnce appends a value a list does not hold.
func addOnce(list []string, value string) []string {
	for _, have := range list {
		if have == value {
			return list
		}
	}
	return append(list, value)
}

// stamp turns a record's time (RFC 3339) into STIX's, or "" for none.
func stamp(recorded string) string {
	t, err := time.Parse(time.RFC3339, recorded)
	if err != nil {
		return ""
	}
	return t.UTC().Format(stampLayout)
}

// organization is the identity of an organization, by its name.
func (b *builder) organization(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	return b.put(Object{Type: typeIdentity, ID: derivedID(typeIdentity, "organization", strings.ToLower(name)),
		Name: name, IdentityClass: "organization"})
}

// subject is the object of the subject itself: an organization's
// identity, or a domain's name.
func (b *builder) subject() string {
	if b.in.SubjectType == "Organization" {
		return b.organization(b.in.Subject)
	}
	id, _ := b.host(b.in.Subject)
	return id
}

// asset adds one of the subject's assets, what it relates to, and the
// organization it is attributed to.
func (b *builder) asset(a export.Asset) {
	id := b.object(a.Kind, a.Asset, stamp(a.FirstStored), stamp(a.LastSeen))
	if id == "" {
		return
	}
	for _, address := range a.Addresses {
		if to, ok := b.host(address); ok {
			b.relate(id, relResolvesTo, to, "")
			b.origin(to, address)
		}
	}
	b.origin(id, a.Asset)

	owner := a.Owner
	if owner == "" && b.in.SubjectType == "Organization" {
		owner = b.in.Subject
	}
	if a.Kind != "organization" {
		b.relate(id, relRelatedTo, b.organization(owner), "Attributed to this organization.")
	}
}

// origin relates an address or a network to the autonomous system that
// announces it, when one is known.
func (b *builder) origin(id, written string) {
	if as := b.in.Origins[written]; as != "" {
		b.relate(id, relBelongsTo, b.object("asn", as, "", ""), "")
	}
}
