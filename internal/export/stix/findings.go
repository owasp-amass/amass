// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package stix

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// attackChain is the kill chain ATT&CK's own objects name their tactics
// in, and the source its techniques are referred to by.
const attackChain = "mitre-attack"

// finding adds one finding as a note about the asset it names, with the
// vulnerability it rests on and the ATT&CK techniques of the attack step
// that uses it. An asset of a type with no object is not named: the note
// is then about the subject.
func (b *builder) finding(f export.Finding) {
	asset := ""
	kind, nameable := kindOfType[f.AssetType]
	if nameable {
		written := f.Asset
		if kind == "service" {
			written = serviceLabel(f.Asset, f.Via)
		}
		asset = b.object(kind, written, "", "")
	}
	via := b.named(f.Via)
	software, service := typeOf(asset) == typeSoftware, typeOf(via) == typeInfra

	vulnerability := ""
	if id := strings.TrimSpace(f.Vulnerability); id != "" {
		v := Object{Type: typeVulnerability, ID: derivedID(typeVulnerability, strings.ToUpper(id)), Name: id}
		if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
			v.ExternalReferences = []ExternalReference{{SourceName: "cve", ExternalID: strings.ToUpper(id)}}
		}
		if f.KnownExploited {
			v.Labels = []string{"known-exploited"}
		}
		vulnerability = b.put(v)
		if software {
			b.relate(asset, relHas, vulnerability, "")
		}
		switch {
		case service:
			b.relate(via, relHas, vulnerability, "")
		case via != "":
			b.relate(via, relRelatedTo, vulnerability, "Runs software with this vulnerability.")
		}
	}
	if software && service {
		b.relate(via, relConsistsOf, asset, "")
	}

	var refs []string
	for _, id := range []string{asset, via, vulnerability} {
		if id != "" {
			refs = addOnce(refs, id)
		}
	}
	for _, t := range f.Techniques {
		pattern := b.technique(t, f.Tactic)
		if pattern == "" {
			continue
		}
		refs = addOnce(refs, pattern)
		b.relate(pattern, relTargets, vulnerability, "")
	}
	if asset == "" && via == "" {
		if about := b.subject(); about != "" {
			refs = append([]string{about}, refs...)
		}
	}
	if len(refs) == 0 {
		return
	}

	// a finding about an asset that is not named is told from the next
	// by its place among them, never by the asset's name
	about := f.Asset
	if !nameable {
		b.unnamed++
		about = strconv.Itoa(b.unnamed)
	}
	note := Object{Type: typeNote, ID: derivedID(typeNote, b.in.SubjectType, strings.ToLower(b.in.Subject), f.Lens,
		f.Kind, about, f.Via, f.Vulnerability), Abstract: f.Title, Content: findingText(f, nameable),
		ObjectRefs: refs}
	if nameable && f.Asset != "" {
		note.Abstract = f.Title + ": " + f.Asset
		if asset != "" {
			note.Abstract = f.Title + ": " + b.objects[b.index[asset]].title()
		}
	}
	for _, label := range []string{f.Lens, f.Kind} {
		if label != "" {
			note.Labels = addOnce(note.Labels, label)
		}
	}
	if f.Severity != "" {
		note.Labels = addOnce(note.Labels, "severity-"+f.Severity)
	}
	b.put(note)
}

// technique adds an ATT&CK technique as an attack pattern, referred to
// as ATT&CK refers to it, in the tactic a finding's attack step gives it.
func (b *builder) technique(id, tactic string) string {
	id = strings.ToUpper(strings.TrimSpace(id))
	if id == "" {
		return ""
	}
	name := b.in.Techniques[id]
	if name == "" {
		name = id
	}
	o := Object{Type: typeAttackPattern, ID: derivedID(typeAttackPattern, id), Name: name,
		ExternalReferences: []ExternalReference{{SourceName: attackChain, ExternalID: id,
			URL: "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"}}}
	if phase := strings.ToLower(strings.Join(strings.Fields(tactic), "-")); phase != "" {
		o.KillChainPhases = []KillChainPhase{{KillChainName: attackChain, PhaseName: phase}}
	}
	return b.put(o)
}

// serviceLabel is a service a finding names, written as the inventory
// writes one: host:port, with the protocol between when it is not TCP. A
// finding names a service by its port and protocol (3389/tcp) and the
// host it is reached through; without the host there is no saying which
// service it is, and "" is returned.
func serviceLabel(service, host string) string {
	if isService(service) {
		return service
	}
	port, protocol, _ := strings.Cut(strings.TrimSpace(service), "/")
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return ""
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || isService(host) || strings.ContainsAny(host, " /") {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if protocol = strings.ToLower(protocol); protocol != "" && protocol != "tcp" {
		return host + ":" + protocol + ":" + port
	}
	return host + ":" + port
}

// typeOf is the type of the object an identifier names.
func typeOf(id string) string {
	t, _, _ := strings.Cut(id, "--")
	return t
}

// findingText says a finding in words, a line for each thing it says. The
// asset is named only when it has an object.
func findingText(f export.Finding, named bool) string {
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	if f.Severity != "" {
		add("Severity: %s", f.Severity)
	}
	if named && f.Asset != "" {
		if f.Via != "" {
			add("Asset: %s (through %s)", f.Asset, f.Via)
		} else {
			add("Asset: %s", f.Asset)
		}
	}
	if f.Count > 0 {
		add("Stands for: %d", f.Count)
	}
	if f.Detail != "" {
		add("%s", f.Detail)
	}
	if f.Vulnerability != "" {
		line := "Vulnerability: " + f.Vulnerability
		if f.CVSS > 0 {
			line += fmt.Sprintf(", CVSS %.1f", f.CVSS)
		}
		if f.KnownExploited {
			line += ", known to be exploited"
		}
		add("%s", line)
	}
	if f.AttackStep != "" {
		line := "Attack step: " + f.AttackStep
		if f.Tactic != "" {
			line += " (" + f.Tactic
			if len(f.Techniques) > 0 {
				line += "; " + strings.Join(f.Techniques, ", ")
			}
			line += ")"
		}
		add("%s", line)
	}
	if f.Fix != "" {
		add("Fix: %s", f.Fix)
	}
	if len(lines) == 0 {
		return f.Title
	}
	return strings.Join(lines, "\n")
}
