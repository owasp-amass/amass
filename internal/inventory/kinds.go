// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package inventory reads an asset inventory another system keeps (an ITAM
// export, a CMDB table, a spreadsheet) and compares it with what Amass
// holds. It imports nothing of Amass but the export records, so it knows
// assets only as kinds and keys: the lenses say what Amass holds.
package inventory

import (
	"net/netip"
	"net/url"
	"strings"
)

// Kind is a kind of asset an inventory lists.
type Kind string

// The kinds compared. Software and organizations are matched by name, so
// their matches are approximate; every other kind is matched exactly.
const (
	Name         Kind = "name"
	Address      Kind = "address"
	Network      Kind = "network"
	Domain       Kind = "domain"
	ASN          Kind = "asn"
	Certificate  Kind = "certificate"
	Service      Kind = "service"
	URL          Kind = "url"
	Bucket       Kind = "bucket"
	Account      Kind = "account"
	Software     Kind = "software"
	App          Kind = "app"
	Organization Kind = "organization"
)

// kindInfo says how a kind is read and matched.
type kindInfo struct {
	kind Kind
	// oam is the Open Asset Model type the kind maps to.
	oam string
	// headers are the column names that hold the kind, as normalized by
	// header: lower case, words joined by "_".
	headers []string
	// approximate marks a kind matched by name.
	approximate bool
	// key turns a value as written into the key it is matched by, or
	// reports that the value is not one of the kind.
	key func(string) (string, bool)
}

// kinds are the kinds, in the order they are reported.
var kinds = []kindInfo{
	{Name, "FQDN", []string{"name", "hostname", "host_name", "host", "fqdn", "dns_name", "dns"}, false, NameKey},
	{Address, "IPAddress", []string{"address", "addresses", "ip", "ip_address", "ip_addresses", "ipaddress", "ip_addr", "ipv4", "ipv6", "primary_ip",
		"primary_ip4", "primary_ip6", "public_ip"}, false, AddressKey},
	{Network, "Netblock", []string{"network", "cidr", "prefix", "subnet", "netblock"}, false, NetworkKey},
	{Domain, "FQDN", []string{"domain", "domain_name", "registered_domain", "zone"}, false, NameKey},
	{ASN, "AutonomousSystem", []string{"asn", "as_number", "autonomous_system"}, false, ASNKey},
	{Certificate, "TLSCertificate", []string{"certificate", "serial", "serial_number", "certificate_serial",
		"cert_serial", "public_key_sha256", "spki_sha256"}, false, HexKey},
	{Service, "Service", []string{"service", "endpoint"}, false, ServiceKey},
	{URL, "URL", []string{"url", "uri", "link", "web_address", "application_url"}, false, URLKey},
	{Bucket, "StorageBucket", []string{"bucket", "bucket_name", "storage_bucket"}, false, BucketKey},
	{Account, "Account", []string{"account", "account_id", "account_number", "cloud_account", "tenant_id",
		"subscription_id", "project_id"}, false, AccountKey},
	{Software, "Product", []string{"software", "product", "product_name", "application", "package"}, true,
		SoftwareKey},
	{App, "Identifier", []string{"app", "app_id", "mobile_app", "bundle_id", "package_name"}, false, AppKey},
	{Organization, "Organization", nil, true, OrganizationKey},
}

// Columns that are not a kind of their own: what else a row says about
// its assets, and the two columns of the plain kind-and-asset layout.
const (
	colPort     = "port"
	colProtocol = "protocol"
	colVersion  = "version"
	colExpires  = "expires"
	colOwner    = "owner"
	colStatus   = "status"
	colKind     = "kind"
	colAsset    = "asset"
)

// attributeHeaders are the column names of those columns.
var attributeHeaders = map[string][]string{
	colPort:     {"port", "port_number"},
	colProtocol: {"protocol", "proto", "transport"},
	colVersion:  {"version", "software_version", "product_version"},
	colExpires: {"expires", "expiry", "expiration", "expires_on", "expiry_date", "expiration_date", "not_after",
		"valid_to", "valid_until", "certificate_expiry", "cert_expiry", "certificate_expiration"},
	colOwner: {"owner", "owner_organization", "owning_organization", "organization", "organisation", "org",
		"company", "tenant", "legal_entity", "subsidiary"},
	colStatus: {"status", "state", "install_status", "operational_status", "lifecycle", "lifecycle_status"},
	colKind:   {"kind", "asset_kind"},
	colAsset:  {"asset", "value", "identifier"},
}

// info returns how a kind is read and matched.
func info(k Kind) (kindInfo, bool) {
	for _, ki := range kinds {
		if ki.kind == k {
			return ki, true
		}
	}
	return kindInfo{}, false
}

// Kinds lists the kinds, in the order they are reported.
func Kinds() []Kind {
	out := make([]Kind, len(kinds))
	for i, ki := range kinds {
		out[i] = ki.kind
	}
	return out
}

// OAMType is the Open Asset Model type a kind maps to.
func OAMType(k Kind) string {
	ki, _ := info(k)
	return ki.oam
}

// Approximate reports whether a kind is matched by name, so that a match
// or a miss may be wrong.
func Approximate(k Kind) bool {
	ki, _ := info(k)
	return ki.approximate
}

// Key turns a value as written into the key its kind is matched by.
func Key(k Kind, value string) (string, bool) {
	ki, ok := info(k)
	if !ok {
		return "", false
	}
	return ki.key(strings.TrimSpace(value))
}

// NameKey is a host or domain name in lower case without its last dot. A
// value with no dot, with a character a name cannot hold, or that is an
// address is not a name.
func NameKey(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), "."))
	if !strings.Contains(v, ".") || len(v) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return "", false
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 {
			return "", false
		}
		for _, r := range label {
			if !wordRune(r) && r != '-' && r != '_' {
				return "", false
			}
		}
	}
	return v, true
}

// AddressKey is an IP address as Go writes it. An address written with its
// network's length (198.51.100.7/24), as an IPAM writes it, is the address.
func AddressKey(v string) (string, bool) {
	v = strings.Trim(strings.TrimSpace(v), "[]")
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Addr().Unmap().String(), true
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return "", false
	}
	return a.Unmap().WithZone("").String(), true
}

// NetworkKey is a network as its first address and length.
func NetworkKey(v string) (string, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(v))
	if err != nil {
		return "", false
	}
	return p.Masked().String(), true
}

// ASNKey is an autonomous system's number, written with or without "AS".
func ASNKey(v string) (string, bool) {
	v = strings.TrimLeft(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(v)), "AS"), "0")
	if v == "" || len(v) > 10 || strings.Trim(v, "0123456789") != "" {
		return "", false
	}
	return v, true
}

// HexKey is a certificate's serial number or a key's hash: its hex digits
// in lower case, without the colons, spaces, "0x" and leading zeros that
// tools write them with.
func HexKey(v string) (string, bool) {
	v = strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(v)))
	v = strings.TrimLeft(strings.TrimPrefix(v, "0x"), "0")
	if len(v) < 2 || strings.Trim(v, "0123456789abcdef") != "" {
		return "", false
	}
	return v, true
}

// ServiceKey is where a service listens, as host:protocol:port. It reads
// host:port (TCP), host:protocol:port and protocol://host:port; an IPv6
// host is written in brackets.
func ServiceKey(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	proto := "tcp"
	if scheme, rest, ok := strings.Cut(v, "://"); ok {
		if scheme == "udp" || scheme == "tcp" {
			proto = scheme
		}
		v = strings.TrimSuffix(rest, "/")
	}
	i := strings.LastIndexByte(v, ':')
	if i <= 0 {
		return "", false
	}
	host, port := v[:i], v[i+1:]
	if j := strings.LastIndexByte(host, ':'); j > 0 && !strings.HasSuffix(host, "]") {
		if p := host[j+1:]; p == "tcp" || p == "udp" {
			host, proto = host[:j], p
		}
	}
	return serviceKey(host, proto, port)
}

// serviceKey is the key of a service on a host, by protocol and port.
func serviceKey(host, proto, port string) (string, bool) {
	port = strings.TrimSpace(port)
	if port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
		return "", false
	}
	if proto = strings.ToLower(strings.TrimSpace(proto)); proto == "" {
		proto = "tcp"
	}
	key, ok := AddressKey(host)
	if !ok {
		if key, ok = NameKey(host); !ok {
			return "", false
		}
	}
	return key + ":" + proto + ":" + strings.TrimLeft(port, "0"), true
}

// URLKey is a web address by its scheme, host, port when it is not the
// scheme's own, and path, without a last "/": what it asks (the query)
// and where in the page it points are left out, since stored URLs keep
// neither.
func URLKey(v string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	schemesOwn := (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443")
	if port != "" && !schemesOwn {
		host += ":" + port
	}
	return u.Scheme + "://" + host + strings.TrimSuffix(u.EscapedPath(), "/"), true
}

// AppKey is a mobile app's ID: an Apple app ID (team ID and bundle ID) or
// an Android package name, in lower case, as stores match them.
func AppKey(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || strings.ContainsAny(v, " \t/@") || !strings.Contains(v, ".") {
		return "", false
	}
	return v, true
}

// BucketKey is a storage bucket's name, without a scheme (s3://, gs://)
// or a path after it.
func BucketKey(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if _, rest, ok := strings.Cut(v, "://"); ok {
		v = rest
	}
	v, _, _ = strings.Cut(v, "/")
	if v == "" || strings.ContainsAny(v, " \t") {
		return "", false
	}
	return v, true
}

// AccountKey is an account's or a tenant's ID in lower case. A mail
// address is not one: it would name a person.
func AccountKey(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || strings.ContainsAny(v, "@ \t") {
		return "", false
	}
	return v, true
}

// wordRune reports whether r is a lower-case letter, a digit or a
// character beyond ASCII: what a word of a name is made of.
func wordRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r > 127
}

// words are a name's letters and digits in lower case, word by word.
func words(v string) []string {
	return strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return !wordRune(r) })
}

// SoftwareKey is a product's name in lower case words, without a version
// after it ("nginx 1.24.0" and "Nginx" are the same product).
func SoftwareKey(v string) (string, bool) {
	w := words(v)
	for i, word := range w {
		if i > 0 && word[0] >= '0' && word[0] <= '9' {
			w = w[:i]
			break
		}
	}
	if len(w) == 0 {
		return "", false
	}
	return strings.Join(w, " "), true
}

// legalForms are the words that say what kind of company a name is, which
// one record of an organization has and another lacks.
var legalForms = map[string]bool{"inc": true, "incorporated": true, "llc": true, "ltd": true, "limited": true,
	"corp": true, "corporation": true, "co": true, "company": true, "gmbh": true, "ag": true, "sa": true,
	"plc": true, "bv": true, "nv": true, "pty": true, "lp": true, "llp": true, "srl": true, "spa": true,
	"oy": true, "ab": true, "kk": true, "the": true}

// OrganizationKey is an organization's name in lower case words, without
// the words for its legal form ("Acme, Inc." and "ACME" are the same).
func OrganizationKey(v string) (string, bool) {
	var kept []string
	for _, word := range words(v) {
		if !legalForms[word] {
			kept = append(kept, word)
		}
	}
	if len(kept) == 0 {
		return "", false
	}
	return strings.Join(kept, " "), true
}
