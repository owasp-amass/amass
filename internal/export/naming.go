// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// kindOfType is the inventory kind an asset of a type in the Asset
// Database is written as, in a format that names what a finding is about.
// A type that is not here is never named: a person, a contact, a phone
// number and a street address among them.
var kindOfType = map[string]string{
	"FQDN":             "name",
	"IPAddress":        "address",
	"Netblock":         "network",
	"AutonomousSystem": "asn",
	"URL":              "url",
	"Service":          "service",
	"StorageBucket":    "bucket",
	"Product":          "software",
	"ProductRelease":   "software",
	"Organization":     "organization",
}

// TypeKind is the inventory kind an asset of a type in the Asset Database
// is written as, and whether an asset of the type may be named at all.
func TypeKind(assetType string) (string, bool) {
	kind, ok := kindOfType[assetType]
	return kind, ok
}

// ServiceHost is the host of a service as the inventory writes one:
// host:port, host:protocol:port, or [address]:port for a version 6
// address.
func ServiceHost(service string) string {
	if strings.HasPrefix(service, "[") {
		if end := strings.Index(service, "]"); end > 0 {
			return service[1:end]
		}
		return ""
	}
	host, _, _ := strings.Cut(service, ":")
	return host
}

// ServiceParts splits a service as the inventory writes one into its
// host, its protocol (tcp when none is written) and its port. What does
// not read as a service is not split.
func ServiceParts(written string) (host, protocol string, port int, ok bool) {
	written = strings.TrimSpace(written)
	if !IsService(written) {
		return "", "", 0, false
	}
	host = ServiceHost(written)
	rest := written[len(host):]
	if strings.HasPrefix(written, "[") {
		rest = written[len(host)+2:]
	}
	parts := strings.Split(strings.TrimPrefix(rest, ":"), ":")
	protocol = "tcp"
	if len(parts) == 2 {
		protocol = strings.ToLower(parts[0])
	}
	port, err := strconv.Atoi(parts[len(parts)-1])
	if host == "" || len(parts) > 2 || protocol == "" || err != nil {
		return "", "", 0, false
	}
	return host, protocol, port, true
}

// IsService reports whether written reads as a service: a host, then a
// port, with or without a protocol between. An address alone is not one.
func IsService(written string) bool {
	if _, err := netip.ParseAddr(written); err == nil {
		return false
	}
	rest := written
	if strings.HasPrefix(written, "[") {
		end := strings.Index(written, "]:")
		if end < 0 {
			return false
		}
		rest = "host" + written[end+1:]
	}
	at := strings.LastIndex(rest, ":")
	if at <= 0 || strings.ContainsAny(rest, "/ ") {
		return false
	}
	port, err := strconv.Atoi(rest[at+1:])
	return err == nil && port > 0 && port < 65536
}

// ServiceLabel is a service a finding names, written as the inventory
// writes one: host:port, with the protocol between when it is not TCP. A
// finding names a service by its port and protocol (3389/tcp) and the
// host it is reached through; without the host there is no saying which
// service it is, and "" is returned.
func ServiceLabel(service, host string) string {
	if IsService(service) {
		return service
	}
	port, protocol, _ := strings.Cut(strings.TrimSpace(service), "/")
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return ""
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || IsService(host) || strings.ContainsAny(host, " /") {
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

// WrittenKind is the inventory kind something reads as when a finding
// names it without saying what it is (what an asset is reached through):
// an address, a service or a host name, or "" for anything else.
func WrittenKind(written string) string {
	written = strings.TrimSpace(written)
	switch {
	case written == "":
		return ""
	case isAddress(written):
		return "address"
	case IsService(written):
		return "service"
	case strings.Contains(written, ".") && !strings.Contains(written, "://") && !strings.ContainsAny(written, " /"):
		return "name"
	}
	return ""
}

func isAddress(written string) bool {
	_, err := netip.ParseAddr(written)
	return err == nil
}

// Named is what a format may say of the asset a finding is about, and
// what tells the finding from every other.
type Named struct {
	// Asset is the asset as it is written, and Kind its inventory kind. A
	// service a finding names by its port is written with its host; an
	// asset of a type that is never named leaves both empty.
	Asset, Kind string
	// Rule is what the finding is a case of: the vulnerability it rests
	// on, or else its lens and kind.
	Rule string
	// Fingerprint is the same for the same finding about the same asset
	// of the same subject in every export, and no other's.
	Fingerprint string
}

// Identify names each finding of a subject. A finding about an asset
// that is not named is told from the next by its place among the
// findings, never by the asset's name: give it every finding of the
// subject, in the order the lenses gave them, and leave any out
// afterwards.
func Identify(subjectType, subject string, findings []Finding) []Named {
	out := make([]Named, len(findings))
	unnamed := 0
	for i, f := range findings {
		n := Named{Rule: RuleOf(f)}
		kind, nameable := TypeKind(f.AssetType)
		about := ""
		if nameable {
			n.Asset, n.Kind = f.Asset, kind
			if kind == "service" {
				if label := ServiceLabel(f.Asset, f.Via); label != "" {
					n.Asset = label
				}
			}
			about = n.Asset
		} else {
			unnamed++
			about = strconv.Itoa(unnamed)
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{subjectType, strings.ToLower(subject), f.Lens, f.Kind, about,
			f.Via, strings.ToUpper(f.Vulnerability)}, "\x00")))
		n.Fingerprint = hex.EncodeToString(sum[:])
		out[i] = n
	}
	return out
}

// HostOf is the host a finding is about, a name or an address, for what
// holds findings to an engagement's scope: the asset itself, the host of
// a service or of a web address, or else what the asset is reached
// through. It is "" for a finding about no host, such as one about an
// organization or a count of people.
func HostOf(n Named, f Finding) string {
	switch n.Kind {
	case "name", "address":
		return n.Asset
	case "service":
		return ServiceHost(n.Asset)
	case "url":
		if u, err := url.Parse(n.Asset); err == nil {
			return strings.ToLower(u.Hostname())
		}
	}
	switch WrittenKind(f.Via) {
	case "name", "address":
		return strings.TrimSpace(f.Via)
	case "service":
		return ServiceHost(strings.TrimSpace(f.Via))
	}
	return ""
}

// VulnerabilityURL is where the record of a vulnerability is read, when
// its ID is a CVE's; an ID of another kind has no one place, and gives
// "".
func VulnerabilityURL(id string) string {
	if id = strings.ToUpper(strings.TrimSpace(id)); !strings.HasPrefix(id, "CVE-") {
		return ""
	}
	return "https://www.cve.org/CVERecord?id=" + id
}

// TechniqueURL is where MITRE describes an ATT&CK technique, or one of
// its sub-techniques. The ID of a tactic is not a technique's, and gives
// "", as no ID does.
func TechniqueURL(id string) string {
	if id = strings.ToUpper(strings.TrimSpace(id)); id == "" || strings.HasPrefix(id, "TA") {
		return ""
	}
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}

// RuleOf is what a finding is a case of: the vulnerability it rests on,
// or else its lens and kind.
func RuleOf(f Finding) string {
	if v := strings.ToUpper(strings.TrimSpace(f.Vulnerability)); v != "" {
		return v
	}
	if f.Lens == "" {
		return f.Kind
	}
	return f.Lens + "/" + f.Kind
}
