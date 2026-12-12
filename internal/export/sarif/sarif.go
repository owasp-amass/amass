// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package sarif writes what Amass found about a subject as a SARIF 2.1.0
// log: the form vulnerability management tools import findings in. SARIF
// was made for findings in source files, so a finding about a host is
// written with the host as its location. The package knows findings only
// as the export records, and makes no request of its own.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

const (
	// Version is the version of SARIF written, and Schema where its
	// schema is.
	Version = "2.1.0"
	Schema  = "https://json.schemastore.org/sarif-2.1.0.json"
	// Tool is the name of the tool the results are from.
	Tool    = "OWASP Amass"
	toolURI = "https://owasp.org/www-project-amass/"
	// Fingerprint names the fingerprint each result carries: the same
	// finding about the same asset has the same one in every export, so a
	// tool can tell a finding it has from a new one.
	Fingerprint = "amassFinding/v1"
)

// The levels of SARIF. A finding Amass rates low or info is a note: none
// would say that nothing was found.
const (
	levelError   = "error"
	levelWarning = "warning"
	levelNote    = "note"
)

// Log is a SARIF log.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is one run of a tool: here, one export of one subject's findings.
type Run struct {
	Tool        ToolInfo       `json:"tool"`
	Automation  *Automation    `json:"automationDetails,omitempty"`
	Invocations []Invocation   `json:"invocations,omitempty"`
	Results     []Result       `json:"results"`
	Properties  map[string]any `json:"properties,omitempty"`
}

// ToolInfo names the tool and the rules its results refer to.
type ToolInfo struct {
	Driver Driver `json:"driver"`
}

// Driver is the tool itself.
type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version,omitempty"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules"`
}

// Automation tells the runs of one subject from another's.
type Automation struct {
	ID string `json:"id"`
}

// Invocation says when the run ended.
type Invocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	EndTimeUTC          string `json:"endTimeUtc,omitempty"`
}

// Text is a message.
type Text struct {
	Text string `json:"text"`
}

// Rule is what a result is a case of: a kind of finding, or one known
// vulnerability.
type Rule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription *Text          `json:"shortDescription,omitempty"`
	FullDescription  *Text          `json:"fullDescription,omitempty"`
	Help             *Text          `json:"help,omitempty"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Default          *Configuration `json:"defaultConfiguration,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

// Configuration is a rule's level when a result gives none.
type Configuration struct {
	Level string `json:"level"`
}

// Result is one finding about one asset.
type Result struct {
	RuleID       string            `json:"ruleId"`
	Level        string            `json:"level"`
	Message      Text              `json:"message"`
	Locations    []Location        `json:"locations,omitempty"`
	Fingerprints map[string]string `json:"partialFingerprints"`
	Properties   map[string]any    `json:"properties,omitempty"`
}

// Location is where a result is: the asset, as an address a tool can show
// and as a name.
type Location struct {
	Physical *Physical `json:"physicalLocation,omitempty"`
	Logical  []Logical `json:"logicalLocations,omitempty"`
}

// Physical is the asset as a URI.
type Physical struct {
	Artifact Artifact `json:"artifactLocation"`
}

// Artifact holds the URI.
type Artifact struct {
	URI string `json:"uri"`
}

// Logical is the asset by name.
type Logical struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// Options say what a log is about.
type Options struct {
	// Subject is the domain or organization asked about, and SubjectType
	// its type in the Asset Database.
	Subject, SubjectType string
	// At is the time of the export, and ToolVersion the version of Amass.
	At          time.Time
	ToolVersion string
}

// Build makes the log of a subject's findings: one result for each
// record, and one rule for each kind of finding and each known
// vulnerability. A result's location is the asset the finding names, or
// for vulnerable software where it runs. An asset of a type that is never
// named (a person's) gives a result with no location and no name. A
// result has a numeric severity only when it rests on a vulnerability
// with a CVSS score: Amass's own high, medium and low are SARIF's error,
// warning and note, and no score is made up for them.
func Build(findings []export.Finding, opt Options) Log {
	at := opt.At
	if at.IsZero() {
		at = time.Now()
	}
	run := Run{
		Tool: ToolInfo{Driver: Driver{Name: Tool, Version: opt.ToolVersion, InformationURI: toolURI,
			Rules: []Rule{}}},
		Invocations: []Invocation{{ExecutionSuccessful: true, EndTimeUTC: at.UTC().Format(time.RFC3339)}},
		Results:     []Result{},
	}
	if opt.Subject != "" {
		run.Automation = &Automation{ID: "amass/" + url.PathEscape(opt.Subject) + "/"}
		run.Properties = map[string]any{"subject": opt.Subject, "subject_type": opt.SubjectType}
	}

	rules := map[string]int{}
	unnamed := 0
	for _, f := range findings {
		kind, nameable := export.TypeKind(f.AssetType)
		asset := f.Asset
		if kind == "service" {
			if label := export.ServiceLabel(f.Asset, f.Via); label != "" {
				asset = label
			}
		}
		if !nameable {
			asset = ""
		}

		id := ruleID(f)
		if _, ok := rules[id]; !ok {
			rules[id] = len(run.Tool.Driver.Rules)
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, rule(id, f))
		}
		// a finding about an asset that is not named is told from the next
		// by its place among them, never by the asset's name
		about := asset
		if !nameable {
			unnamed++
			about = strconv.Itoa(unnamed)
		}
		res := Result{RuleID: id, Level: level(f.Severity), Message: Text{Text: message(f, asset)},
			Fingerprints: map[string]string{Fingerprint: fingerprint(opt, f, about)},
			Properties:   properties(f, asset)}
		if loc, ok := location(f, kind, asset); ok {
			res.Locations = []Location{loc}
		}
		run.Results = append(run.Results, res)
	}
	return Log{Schema: Schema, Version: Version, Runs: []Run{run}}
}

// Results is how many results the log holds.
func (l Log) Results() int {
	n := 0
	for _, run := range l.Runs {
		n += len(run.Results)
	}
	return n
}

// Write writes the log as JSON. Text is escaped as JSON requires and no
// further, so that a web address reads as it was stored.
func (l Log) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(l)
}

// ruleID is the rule a finding is a case of: the vulnerability it rests
// on, or else its lens and kind.
func ruleID(f export.Finding) string {
	if v := strings.ToUpper(strings.TrimSpace(f.Vulnerability)); v != "" {
		return v
	}
	if f.Lens == "" {
		return f.Kind
	}
	return f.Lens + "/" + f.Kind
}

// rule describes a rule from the first finding that is a case of it.
func rule(id string, f export.Finding) Rule {
	tags := []string{"security", "attack-surface"}
	add := func(tag string) {
		if tag = strings.TrimSpace(tag); tag != "" {
			tags = append(tags, tag)
		}
	}
	add(f.Lens)
	add(strings.ToLower(strings.Join(strings.Fields(f.Tactic), "-")))
	for _, t := range f.Techniques {
		add(t)
	}
	r := Rule{ID: id, Name: f.Title, ShortDescription: &Text{Text: f.Title},
		Default: &Configuration{Level: level(f.Severity)}, Properties: map[string]any{"tags": tags}}

	var full []string
	if f.Vulnerability != "" {
		r.ShortDescription = &Text{Text: id + ": " + f.Title}
		if strings.HasPrefix(id, "CVE-") {
			r.HelpURI = "https://www.cve.org/CVERecord?id=" + id
		}
		if f.Detail != "" {
			full = append(full, sentence(f.Detail))
		}
		if f.KnownExploited {
			r.Properties["tags"] = append(tags, "known-exploited")
			full = append(full, "It is known to be exploited.")
		}
		if f.CVSS > 0 {
			// the numeric severity tools read, given only where a score exists
			r.Properties["security-severity"] = strconv.FormatFloat(f.CVSS, 'f', 1, 64)
		}
	}
	if f.AttackStep != "" {
		step := "Attack step: " + f.AttackStep
		if f.Tactic != "" {
			step += " (" + f.Tactic
			if len(f.Techniques) > 0 {
				step += "; " + strings.Join(f.Techniques, ", ")
			}
			step += ")"
		}
		full = append(full, sentence(step))
	}
	if f.Fix != "" {
		full = append(full, sentence("Fix: "+f.Fix))
		r.Help = &Text{Text: f.Fix}
	}
	if len(full) > 0 {
		r.FullDescription = &Text{Text: strings.Join(full, " ")}
	}
	return r
}

// sentence ends text with a full stop when it has none.
func sentence(text string) string {
	text = strings.TrimSpace(text)
	if text == "" || strings.ContainsAny(text[len(text)-1:], ".!?") {
		return text
	}
	return text + "."
}

// level is the SARIF level of a severity.
func level(severity string) string {
	switch severity {
	case export.SeverityHigh:
		return levelError
	case export.SeverityMedium:
		return levelWarning
	}
	return levelNote
}

// message says a finding in a line a tool can use as its title: what was
// found and the asset it is about, then what there is to add.
func message(f export.Finding, asset string) string {
	head := f.Title
	if f.Vulnerability != "" {
		head = strings.ToUpper(f.Vulnerability)
		if asset != "" {
			head += " in " + asset
		}
		if f.Via != "" {
			head += " on " + f.Via
		}
	} else if asset != "" {
		head += ": " + asset
	}
	if f.Count > 0 {
		head += " (" + strconv.Itoa(f.Count) + ")"
	}
	if f.Detail != "" {
		return sentence(head) + " " + sentence(f.Detail)
	}
	return head
}

// properties are what else a result says, for a tool that reads them.
func properties(f export.Finding, asset string) map[string]any {
	p := map[string]any{"severity": f.Severity, "lens": f.Lens, "kind": f.Kind}
	set := func(name, value string) {
		if value != "" {
			p[name] = value
		}
	}
	set("asset", asset)
	if asset != "" {
		set("asset_type", f.AssetType)
		set("asset_id", f.AssetID)
	}
	set("via", f.Via)
	set("vulnerability", f.Vulnerability)
	set("attack_step", f.AttackStep)
	set("tactic", f.Tactic)
	if f.Count > 0 {
		p["count"] = f.Count
	}
	if f.CVSS > 0 {
		p["cvss"] = f.CVSS
	}
	if f.KnownExploited {
		p["known_exploited"] = true
	}
	if len(f.Techniques) > 0 {
		p["techniques"] = f.Techniques
	}
	return p
}

// fingerprint is what tells a finding about an asset from every other.
func fingerprint(opt Options, f export.Finding, about string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{opt.SubjectType, strings.ToLower(opt.Subject), f.Lens, f.Kind,
		about, f.Via, strings.ToUpper(f.Vulnerability)}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// location is where a finding is: the asset it names, and for software
// the host or service it runs on, since a tool lists findings by where
// they are. A finding that names nothing has none.
func location(f export.Finding, kind, asset string) (Location, bool) {
	if asset == "" {
		return Location{}, false
	}
	loc := Location{Logical: []Logical{{Name: asset, FullyQualifiedName: asset, Kind: "resource"}}}
	where, whereKind := asset, kind
	if kind == "software" && f.Via != "" {
		loc.Logical[0].FullyQualifiedName = f.Via + "/" + asset
		if via := export.WrittenKind(f.Via); via != "" {
			where, whereKind = f.Via, via
		}
	}
	if uri := assetURI(whereKind, where); uri != "" {
		loc.Physical = &Physical{Artifact: Artifact{URI: uri}}
	}
	return loc, true
}

// assetURI writes an asset as a URI reference, which SARIF asks a
// location to be: a web address as it is, a name or a version 4 address
// bare, a service as protocol://host:port, and a version 6 address in
// brackets after "//". An asset with no such form has none.
func assetURI(kind, written string) string {
	switch kind {
	case "url":
		if u, err := url.Parse(written); err == nil && u.Scheme != "" && u.Host != "" {
			return u.String()
		}
	case "name", "domain":
		return strings.ToLower(strings.TrimSuffix(written, "."))
	case "address":
		if addr, err := netip.ParseAddr(written); err == nil {
			if addr.Is4() {
				return addr.String()
			}
			return "//[" + addr.String() + "]"
		}
	case "network":
		if p, err := netip.ParsePrefix(written); err == nil && p.Addr().Is4() {
			return p.Masked().String()
		}
	case "service":
		host := export.ServiceHost(written)
		rest := strings.TrimPrefix(strings.TrimPrefix(written, "["+host+"]"), host)
		parts := strings.Split(strings.TrimPrefix(rest, ":"), ":")
		protocol, port := "tcp", parts[len(parts)-1]
		if len(parts) == 2 {
			protocol = strings.ToLower(parts[0])
		}
		if !export.IsService(written) || host == "" {
			return ""
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return fmt.Sprintf("%s://%s:%s", protocol, host, port)
	case "bucket", "software":
		// a colon in the first part of a relative reference would read as
		// a scheme
		if !strings.Contains(written, ":") {
			return url.PathEscape(written)
		}
	}
	return ""
}
