// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"net/netip"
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
