// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package stix

import (
	"net/netip"
	"strconv"
	"strings"
)

// kindOfType is the inventory kind an asset of a type in the Asset
// Database is written as. A type that is not here has no object: a
// person, a contact, a phone number and a street address among them, so
// none of those is ever named.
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

// object adds the object of an asset of an inventory kind, as written,
// and returns its identifier; "" when the kind has no object or the asset
// is not one of the kind. first and last are when the asset was first
// stored and last seen, when known.
func (b *builder) object(kind, written, first, last string) string {
	written = strings.TrimSpace(written)
	if written == "" {
		return ""
	}
	key := kind + "\x00" + written
	if id, ok := b.labels[key]; ok {
		return id
	}
	id := ""
	switch kind {
	case "name", "domain", "address", "network":
		id, _ = b.host(written)
	case "asn":
		number, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(written), "AS"))
		if err != nil || number <= 0 {
			return ""
		}
		id = b.put(Object{Type: typeAS, ID: observableID(typeAS, map[string]any{"number": number}), Number: number})
	case "url":
		id = b.put(Object{Type: typeURL, ID: observableID(typeURL, map[string]any{"value": written}), Value: written})
	case "certificate":
		id = b.put(Object{Type: typeCertificate, ID: observableID(typeCertificate,
			map[string]any{"serial_number": written}), SerialNumber: written})
	case "software":
		id = b.put(Object{Type: typeSoftware, ID: observableID(typeSoftware, map[string]any{"name": written}),
			Name: written})
	case "account":
		// an account is listed by its number or a tenant's ID, never by a
		// user's name
		id = b.put(Object{Type: typeAccount, ID: observableID(typeAccount, map[string]any{"user_id": written}),
			UserID: written})
	case "service":
		id = b.put(Object{Type: typeInfra, ID: derivedID(typeInfra, "service", strings.ToLower(written)),
			Name: written, Labels: []string{"service"}, Created: first, FirstSeen: first, LastSeen: last})
		if isService(written) {
			if host, ok := b.host(serviceHost(written)); ok {
				b.relate(id, relConsistsOf, host, "")
			}
		}
	case "bucket":
		id = b.put(Object{Type: typeInfra, ID: derivedID(typeInfra, "bucket", written), Name: written,
			Labels: []string{"storage-bucket"}, Created: first, FirstSeen: first, LastSeen: last})
	case "organization":
		id = b.organization(written)
	}
	if id != "" {
		b.labels[key] = id
	}
	return id
}

// host adds the observable of a name, an address or a range of
// addresses, and reports whether written is one.
func (b *builder) host(written string) (string, bool) {
	written = strings.TrimSpace(written)
	if addr, err := netip.ParseAddr(written); err == nil {
		return b.address(addr.Is4() || addr.Is4In6(), addr.Unmap().String()), true
	}
	if prefix, err := netip.ParsePrefix(written); err == nil {
		return b.address(prefix.Addr().Is4(), prefix.Masked().String()), true
	}
	name := strings.ToLower(strings.TrimSuffix(written, "."))
	if name == "" || strings.ContainsAny(name, " /:@\t\n") {
		return "", false
	}
	return b.put(Object{Type: typeDomain, ID: observableID(typeDomain, map[string]any{"value": name}),
		Value: name}), true
}

// address adds the observable of an address or a range, of version 4 or 6.
func (b *builder) address(v4 bool, value string) string {
	t := typeIPv6
	if v4 {
		t = typeIPv4
	}
	return b.put(Object{Type: t, ID: observableID(t, map[string]any{"value": value}), Value: value})
}

// serviceHost is the host of a service as the inventory writes one:
// host:port, host:protocol:port, or [address]:port for a version 6
// address.
func serviceHost(service string) string {
	if strings.HasPrefix(service, "[") {
		if end := strings.Index(service, "]"); end > 0 {
			return service[1:end]
		}
		return ""
	}
	host, _, _ := strings.Cut(service, ":")
	return host
}

// isService reports whether written reads as a service: a host, then a
// port, with or without a protocol between. An address alone is not one.
func isService(written string) bool {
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

// named finds the object of something a finding names without saying
// what it is (what an asset is reached through): the object an asset so
// written already became, or else an address, a service or a host name
// when it reads as one. Anything else has no object.
func (b *builder) named(written string) string {
	written = strings.TrimSpace(written)
	if written == "" {
		return ""
	}
	for _, kind := range []string{"service", "name", "domain", "address", "network", "bucket", "url", "software"} {
		if id, ok := b.labels[kind+"\x00"+written]; ok {
			return id
		}
	}
	if _, err := netip.ParseAddr(written); err == nil {
		return b.object("address", written, "", "")
	}
	if isService(written) {
		return b.object("service", written, "", "")
	}
	if strings.Contains(written, ".") && !strings.Contains(written, "://") {
		return b.object("name", written, "", "")
	}
	return ""
}
