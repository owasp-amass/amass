// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package misp writes a subject's assets and findings as one MISP event,
// and puts it into a MISP instance: created the first time, and updated
// in place every time after, since the event and each attribute have an
// ID that is the same from one run to the next. What it carries is the
// subject's own attack surface, not indicators of compromise, so no
// attribute is ever marked for detection (to_ids is always off), and the
// event is never published by Amass.
package misp

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/stix"
)

// Name names MISP in -to, and its settings in the configuration
// (options.export.misp).
const Name = "misp"

// CredentialSource is the name its API key is stored under: amass secrets
// set -set export MISP apikey.
const CredentialSource = "MISP"

// The distribution levels of MISP, by number: who an event reaches.
const (
	YourOrganisation    = 0
	ThisCommunity       = 1
	ConnectedCommunity  = 2
	AllCommunities      = 3
	SharingGroup        = 4
	inheritDistribution = "5"
)

// Input is what an event is made from.
type Input struct {
	// Subject is the domain or organization asked about.
	Subject string
	// Assets and Findings are what amass export inventory and amass export
	// findings give for it.
	Assets   []export.Asset
	Findings []export.Finding
}

// Options say how an event is made.
type Options struct {
	// At is the time of the export.
	At time.Time
	// TLP is the mark the event is tagged with, read as -tlp reads it.
	TLP string
	// Distribution is who the event reaches (YourOrganisation...), and
	// SharingGroup the group's ID when it is SharingGroup.
	Distribution int
	SharingGroup string
}

// Event is a MISP event as its REST API takes it.
type Event struct {
	Event Body `json:"Event"`
}

// Body is what an event holds.
type Body struct {
	UUID           string      `json:"uuid"`
	Info           string      `json:"info"`
	Date           string      `json:"date"`
	ThreatLevelID  string      `json:"threat_level_id"`
	Analysis       string      `json:"analysis"`
	Distribution   string      `json:"distribution"`
	SharingGroupID string      `json:"sharing_group_id"`
	Published      bool        `json:"published"`
	Timestamp      string      `json:"timestamp"`
	Tag            []Tag       `json:"Tag,omitempty"`
	Attribute      []Attribute `json:"Attribute"`
}

// Tag is a tag of an event.
type Tag struct {
	Name string `json:"name"`
}

// Attribute is one attribute of an event.
type Attribute struct {
	UUID         string `json:"uuid"`
	Type         string `json:"type"`
	Category     string `json:"category"`
	Value        string `json:"value"`
	ToIDS        bool   `json:"to_ids"`
	Distribution string `json:"distribution"`
	Comment      string `json:"comment,omitempty"`
	FirstSeen    string `json:"first_seen,omitempty"`
	LastSeen     string `json:"last_seen,omitempty"`
}

// namespace is Amass's namespace for the IDs of MISP events and their
// attributes.
var namespace = [16]byte{0x2b, 0x8e, 0x41, 0x6d, 0x03, 0x7a, 0x4f, 0x1c, 0x9e, 0x55, 0x6b, 0x20, 0xd1, 0x84,
	0x3a, 0xc7}

// uuid5 is the version 5 UUID of a name in Amass's namespace.
func uuid5(name string) string {
	h := sha1.New()
	_, _ = h.Write(namespace[:])
	_, _ = h.Write([]byte(name))
	sum := h.Sum(nil)[:16]
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	x := hex.EncodeToString(sum)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// EventUUID is the ID of a subject's event: the same every run.
func EventUUID(subject string) string {
	return uuid5("event|" + strings.ToLower(strings.TrimSpace(subject)))
}

// Check refuses a mark or a distribution that is not one, before
// anything is read for the event.
func (o Options) Check() error {
	if _, err := stix.Mark(o.TLP); err != nil {
		return err
	}
	if o.Distribution < YourOrganisation || o.Distribution > SharingGroup {
		return fmt.Errorf("misp distribution %d: use 0 (your organisation only) to 3 (all communities), or 4 with "+
			"a sharing_group", o.Distribution)
	}
	if o.Distribution == SharingGroup {
		if _, err := strconv.Atoi(o.SharingGroup); err != nil {
			return fmt.Errorf("misp distribution 4 needs the sharing_group's ID, a number, not %q", o.SharingGroup)
		}
	}
	return nil
}

// Build makes the subject's event: an attribute for each asset MISP has a
// type for and for each finding, every one with to_ids off.
func Build(in Input, opt Options) (Event, error) {
	if err := opt.Check(); err != nil {
		return Event{}, err
	}
	mark, _ := stix.Mark(opt.TLP)
	at := opt.At.UTC()
	b := Body{UUID: EventUUID(in.Subject), Info: "OWASP Amass: the attack surface of " + in.Subject,
		Date: at.Format("2006-01-02"), ThreatLevelID: "4", Analysis: "1",
		Distribution: strconv.Itoa(opt.Distribution), SharingGroupID: "0", Timestamp: strconv.FormatInt(at.Unix(), 10),
		Attribute: []Attribute{}}
	if opt.Distribution == SharingGroup {
		b.SharingGroupID = opt.SharingGroup
	}
	if mark != stix.TLPNone {
		b.Tag = append(b.Tag, Tag{Name: "tlp:" + mark})
	}
	seen := map[string]bool{}
	add := func(a Attribute) {
		a.UUID = uuid5(in.Subject + "|" + a.Type + "|" + a.Value + "|" + a.Comment)
		if seen[a.UUID] || a.Value == "" {
			return
		}
		seen[a.UUID] = true
		a.ToIDS, a.Distribution = false, inheritDistribution
		b.Attribute = append(b.Attribute, a)
	}
	for _, a := range in.Assets {
		if attr, ok := assetAttribute(a); ok {
			add(attr)
		}
	}
	for _, f := range in.Findings {
		for _, attr := range findingAttributes(f) {
			add(attr)
		}
	}
	sort.SliceStable(b.Attribute, func(i, j int) bool {
		if b.Attribute[i].Type != b.Attribute[j].Type {
			return b.Attribute[i].Type < b.Attribute[j].Type
		}
		return b.Attribute[i].Value < b.Attribute[j].Value
	})
	return Event{Event: b}, nil
}

// assetAttribute is an asset as a MISP attribute, when MISP has a type for
// it. A person, a contact, an account and an organization are not
// written: the event is about the subject's network.
func assetAttribute(a export.Asset) (Attribute, bool) {
	attr := Attribute{Category: "Network activity", Value: strings.TrimSpace(a.Asset), Comment: a.Kind,
		FirstSeen: a.FirstStored, LastSeen: a.LastSeen}
	switch a.Kind {
	case "name":
		attr.Type = "hostname"
	case "domain":
		attr.Type = "domain"
	case "address", "network":
		attr.Type = "ip-dst"
	case "asn":
		attr.Type, attr.Value = "AS", strings.TrimPrefix(strings.ToUpper(attr.Value), "AS")
	case "url":
		attr.Type = "url"
	case "service":
		// host:protocol:port
		parts := strings.Split(attr.Value, ":")
		if len(parts) < 3 {
			return attr, false
		}
		host, port := strings.Join(parts[:len(parts)-2], ":"), parts[len(parts)-1]
		attr.Type = "hostname|port"
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			attr.Type = "ip-dst|port"
		}
		attr.Value = strings.Trim(host, "[]") + "|" + port
	case "certificate":
		attr.Type, attr.Category = "text", "Other"
		attr.Comment = "certificate"
	case "software":
		attr.Type, attr.Category = "text", "Other"
		attr.Comment = "software"
		if a.Version != "" {
			attr.Value += " " + a.Version
		}
	case "bucket":
		attr.Type, attr.Category = "text", "Other"
		attr.Comment = "storage bucket"
	default:
		return attr, false
	}
	return attr, attr.Value != ""
}

// findingAttributes are a finding as MISP attributes: its words as text,
// and the vulnerability it rests on, when one does.
func findingAttributes(f export.Finding) []Attribute {
	words := strings.TrimSpace(f.Title)
	if f.Asset != "" {
		words += ": " + f.Asset
	}
	if f.Detail != "" {
		words += " (" + f.Detail + ")"
	}
	comment := strings.TrimSpace("finding, " + f.Severity)
	out := []Attribute{{Type: "text", Category: "Other", Value: words, Comment: comment}}
	if v := strings.TrimSpace(f.Vulnerability); strings.HasPrefix(strings.ToUpper(v), "CVE-") {
		out = append(out, Attribute{Type: "vulnerability", Category: "External analysis", Value: strings.ToUpper(v),
			Comment: strings.TrimSpace(f.Software + " " + f.Asset)})
	}
	return out
}

// Write writes the event as the REST API takes it, indented.
func (e Event) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(e)
}
