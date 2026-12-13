// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package faraday writes a subject's findings for Faraday, which keeps a
// vulnerability on the host or the service it is about: as the CSV
// Faraday's own importer reads, and as the same hosts, services and
// vulnerabilities sent to a workspace over Faraday's API, the way
// Faraday's own command line sends a report it has read.
//
// A finding about no host has no place in Faraday and is left out and
// counted. No vulnerability is marked confirmed: Amass tests nothing.
// Faraday treats what is sent as an import, as it does any tool's
// report: see Client.Send.
package faraday

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/export"
)

const (
	// unknownService names a service whose kind a finding does not say.
	unknownService = "unknown"
	// tag marks what Amass gave Faraday, so that it can be found there.
	tag = "amass"
	// note ends every description.
	note = "Reported by OWASP Amass from what can be seen from outside. It was not tested."
)

// severities are Amass's severities in Faraday's words.
var severities = map[string]string{export.SeverityHigh: "high", export.SeverityMedium: "med",
	export.SeverityLow: "low", export.SeverityInfo: "info"}

// Report is a subject's findings as Faraday holds them: hosts, the
// services on them, and a vulnerability on each host or service a
// finding is about.
type Report struct {
	Hosts []Host
	// NoHost is how many findings were left out because they are about no
	// host.
	NoHost int
}

// Host is a host as Faraday's API takes one.
type Host struct {
	IP              string          `json:"ip"`
	Hostnames       []string        `json:"hostnames"`
	Description     string          `json:"description"`
	MAC             *string         `json:"mac"`
	OS              string          `json:"os"`
	Credentials     []string        `json:"credentials"`
	Services        []Service       `json:"services"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	Tags            []string        `json:"tags"`
}

// Service is a service of a host.
type Service struct {
	Name            string          `json:"name"`
	Protocol        string          `json:"protocol"`
	Port            int             `json:"port"`
	Status          string          `json:"status"`
	Version         *string         `json:"version"`
	Description     *string         `json:"description"`
	Credentials     []string        `json:"credentials"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	Tags            []string        `json:"tags"`
}

// Reference is where to read more about a vulnerability.
type Reference struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// Score is a CVSS score, which Amass does not give.
type Score struct {
	Base *float64 `json:"base_score"`
}

// Vulnerability is a finding about a host or a service. Every field
// Faraday's own importer sends is sent, the empty ones too.
type Vulnerability struct {
	Name             string          `json:"name"`
	Desc             string          `json:"desc"`
	Severity         string          `json:"severity"`
	Refs             []Reference     `json:"refs"`
	ExternalID       string          `json:"external_id"`
	Type             string          `json:"type"`
	Resolution       string          `json:"resolution"`
	Data             *string         `json:"data"`
	CustomFields     map[string]any  `json:"custom_fields"`
	Status           string          `json:"status"`
	Impact           map[string]bool `json:"impact"`
	PolicyViolations []string        `json:"policyviolations"`
	CVE              []string        `json:"cve"`
	CVSS3            Score           `json:"cvss3"`
	CVSS2            Score           `json:"cvss2"`
	EaseOfResolution *string         `json:"easeofresolution"`
	Confirmed        bool            `json:"confirmed"`
	Tags             []string        `json:"tags"`
	CWE              []string        `json:"cwe"`
	CVSS4            Score           `json:"cvss4"`
}

// Build places each finding on the host or the service it is about.
// named is what each finding may be called (export.Identify). A finding
// of software or a web address is on the service or the host it was
// reached through, and says what it is about.
func Build(findings []export.Finding, named []export.Named) Report {
	var r Report
	hosts := map[string]int{}
	for i, f := range findings {
		n := named[i]
		host := export.HostOf(n, f)
		if host == "" {
			r.NoHost++
			continue
		}
		at, known := hosts[strings.ToLower(host)]
		if !known {
			h := Host{IP: host, Hostnames: []string{}, OS: unknownService, Credentials: []string{}, Services: []Service{},
				Vulnerabilities: []Vulnerability{}, Tags: []string{}}
			if _, err := netip.ParseAddr(host); err != nil {
				h.Hostnames = []string{host}
			}
			at = len(r.Hosts)
			hosts[strings.ToLower(host)] = at
			r.Hosts = append(r.Hosts, h)
		}
		h := &r.Hosts[at]
		v := vulnerability(f, n, host)
		where := f.Via
		if n.Kind == "service" {
			where = n.Asset
		}
		_, protocol, port, ok := export.ServiceParts(where)
		if !ok {
			h.Vulnerabilities = append(h.Vulnerabilities, v)
			continue
		}
		s := -1
		for j := range h.Services {
			if h.Services[j].Port == port && h.Services[j].Protocol == protocol {
				s = j
			}
		}
		if s < 0 {
			s = len(h.Services)
			h.Services = append(h.Services, Service{Name: unknownService, Protocol: protocol, Port: port, Status: "open",
				Credentials: []string{}, Vulnerabilities: []Vulnerability{}, Tags: []string{}})
		}
		h.Services[s].Vulnerabilities = append(h.Services[s].Vulnerabilities, v)
	}
	return r
}

// vulnerability is a finding as a vulnerability of the host it is about.
func vulnerability(f export.Finding, n export.Named, host string) Vulnerability {
	name := f.Title
	cve := []string{}
	refs := []Reference{}
	if id := strings.ToUpper(strings.TrimSpace(f.Vulnerability)); id != "" {
		name = id + ": " + f.Title
		if u := export.VulnerabilityURL(id); u != "" {
			cve, refs = append(cve, id), append(refs, Reference{Name: u, Type: "other"})
		}
	}
	for _, technique := range f.Techniques {
		if u := export.TechniqueURL(technique); u != "" {
			refs = append(refs, Reference{Name: u, Type: "other"})
		}
	}
	var parts []string
	if n.Asset != "" && !strings.EqualFold(n.Asset, host) && n.Kind != "service" {
		parts = append(parts, "Affected: "+n.Asset)
	}
	if f.Detail != "" {
		parts = append(parts, f.Detail)
	}
	if f.AttackStep != "" {
		parts = append(parts, "Attack step: "+f.AttackStep)
	}
	if attack := strings.Join(f.Techniques, ", "); f.Tactic != "" || attack != "" {
		parts = append(parts, "MITRE ATT&CK: "+strings.TrimSuffix(f.Tactic+": "+attack, ": "))
	}
	severity, ok := severities[f.Severity]
	if !ok {
		severity = "unclassified"
	}
	id := n.Fingerprint
	if len(id) > 16 {
		id = id[:16]
	}
	return Vulnerability{Name: name, Desc: strings.Join(append(parts, note), "\n\n"), Severity: severity, Refs: refs,
		ExternalID: "amass-" + id, Type: "Vulnerability", Resolution: f.Fix, CustomFields: map[string]any{},
		Status: "open", Impact: map[string]bool{"accountability": false, "confidentiality": false,
			"availability": false, "integrity": false}, PolicyViolations: []string{}, CVE: cve, Tags: []string{tag},
		CWE: []string{}}
}

// Counts are how many hosts, services and vulnerabilities the report
// holds.
func (r Report) Counts() (hosts, services, vulnerabilities int) {
	for _, h := range r.Hosts {
		vulnerabilities += len(h.Vulnerabilities)
		services += len(h.Services)
		for _, s := range h.Services {
			vulnerabilities += len(s.Vulnerabilities)
		}
	}
	return len(r.Hosts), services, vulnerabilities
}

// columns are the columns of the CSV, by the names Faraday's importer
// reads them by.
var columns = []string{"target", "hostnames", "port", "protocol", "service_name", "name", "desc", "severity",
	"resolution", "refs", "cve", "external_id", "status", "confirmed", "tags"}

// list writes a list as Faraday's importer reads one: it evaluates the
// cell as a Python list, which a JSON list of strings is.
func list(values []string) string {
	if values == nil {
		values = []string{}
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(values)
	return strings.TrimSpace(b.String())
}

// WriteCSV writes the report as the CSV Faraday imports (its Faraday CSV
// importer): a row for each vulnerability, with its host and, when it is
// on one, its service.
func (r Report) WriteCSV(w io.Writer) error {
	out := csv.NewWriter(w)
	if err := out.Write(columns); err != nil {
		return err
	}
	row := func(h Host, port, protocol, service string, v Vulnerability) error {
		refs := make([]string, len(v.Refs))
		for i, ref := range v.Refs {
			refs[i] = ref.Name
		}
		return out.Write([]string{h.IP, list(h.Hostnames), port, protocol, service, v.Name, v.Desc, v.Severity,
			v.Resolution, list(refs), list(v.CVE), v.ExternalID, v.Status, "False", list(v.Tags)})
	}
	for _, h := range r.Hosts {
		for _, v := range h.Vulnerabilities {
			if err := row(h, "", "", "", v); err != nil {
				return err
			}
		}
		for _, s := range h.Services {
			for _, v := range s.Vulnerabilities {
				if err := row(h, strconv.Itoa(s.Port), s.Protocol, s.Name, v); err != nil {
					return err
				}
			}
		}
	}
	out.Flush()
	return out.Error()
}
