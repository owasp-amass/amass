// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/nyaruka/phonenumbers"
	"github.com/owasp-amass/amass/v5/internal/graph"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
)

// networkReason returns why a plan's interface or active routes cannot be
// used, or "". They are checked for form only: the engine looks for the
// interfaces and the proxy on its own host when the run starts.
func networkReason(mode Mode, iface, route, udp string) string {
	if iface != "" {
		if err := amassnet.CheckInterfaceSpec(iface); err != nil {
			return err.Error()
		}
	}
	if route == "" && udp == "" {
		return ""
	}
	if mode != Active {
		return "an active route applies to active mode only"
	}

	if route != "" {
		if err := amassnet.CheckRouteSpec(route); err != nil {
			return err.Error()
		}
		if u, err := url.Parse(route); err == nil && u.User != nil {
			if _, set := u.User.Password(); set {
				return "a plan never carries a proxy password; set it in options.active_route of the configuration"
			}
		}
	}
	if udp != "" {
		if err := amassnet.CheckInterfaceSpec(udp); err != nil {
			return "the active UDP route: " + err.Error()
		}
	}
	return ""
}

// scopeOf validates one target for collection in mode and returns its scope
// type and canonical value, or the reason it cannot be collected.
func scopeOf(target graph.AssetSelector, mode Mode) (string, string, string) {
	value := strings.TrimSpace(target.Value)
	if target.EntityID != "" || value == "" {
		return "", "", "an exact field/value identifier is required for collection"
	}

	switch {
	case target.Type == "FQDN" && target.Field == "name":
		value = strings.ToLower(strings.TrimSuffix(value, "."))
		if len(value) > 253 || !strings.Contains(value, ".") || strings.Contains(value, "..") {
			return "", "", "invalid FQDN"
		}
		for _, label := range strings.Split(value, ".") {
			if !dnsLabel.MatchString(label) {
				return "", "", "invalid DNS label"
			}
		}

		return "domain", value, ""
	case target.Type == "IPAddress" && target.Field == "address":
		addr, err := netip.ParseAddr(value)
		if err != nil || !public(addr) {
			return "", "", "only valid public unicast IPs are supported for collection"
		}

		return "ip", addr.Unmap().String(), ""
	case target.Type == "Netblock" && target.Field == "cidr":
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.IsValid() || !public(prefix.Addr()) {
			return "", "", "only public CIDR ranges are supported for collection"
		}

		prefix = prefix.Masked()
		if mode == Active && ((prefix.Addr().Is4() && prefix.Bits() < maxActiveIPv4Prefix) ||
			(prefix.Addr().Is6() && prefix.Bits() < maxActiveIPv6Prefix)) {
			return "", "", fmt.Sprintf("active collection covers at most a /%d IPv4 or /%d IPv6 range; split "+
				"the range or collect it passively", maxActiveIPv4Prefix, maxActiveIPv6Prefix)
		}

		return "cidr", prefix.String(), ""
	case target.Type == "AutonomousSystem" && target.Field == "number":
		asn, err := strconv.ParseUint(value, 10, 32)
		if err != nil || asn == 0 {
			return "", "", "invalid autonomous system number"
		}

		return "asn", fmt.Sprint(asn), ""
	case target.Type == "Phone" && target.Field == "e164":
		// A phone seed resolves the organizations tied to the number and their
		// domains; it probes no hosts, so it is collected passively only.
		if mode == Active {
			return "", "", "a phone number resolves organizations and is collected passively; it cannot be an " +
				"active target. Enumerate the resolved domains actively instead."
		}
		// Normalize to E.164 so the seed matches the stored Phone, whose key is
		// its E.164 form, and so the reverse lookup's digit match is reliable.
		e164 := NormalizePhone(value)
		if countDigits(e164) < 7 {
			return "", "", "invalid phone number"
		}

		return "phone", e164, ""
	case target.Type == "StreetAddress" && target.Field == "address":
		// Likewise an address resolves the organizations at it; passive only.
		if mode == Active {
			return "", "", "an address resolves organizations and is collected passively; it cannot be an " +
				"active target. Enumerate the resolved domains actively instead."
		}
		if value == "" {
			return "", "", "invalid address"
		}

		return "street_address", value, ""
	}

	return "", "", "this OAM selector has no approved direct enumeration adapter"
}

// NormalizePhone returns raw as an E.164 number when it parses as a valid
// number, so a phone seed a user types in any format ("+1 315-555-0100",
// "+13155550100") matches the stored Phone, whose key is its E.164 form. A
// number that cannot be parsed to E.164 — for example a bare national number
// with no country code — is returned trimmed and unchanged, so an exact stored
// value can still match.
func NormalizePhone(raw string) string {
	s := strings.TrimSpace(raw)
	if num, err := phonenumbers.Parse(s, ""); err == nil && phonenumbers.IsValidNumber(num) {
		return phonenumbers.Format(num, phonenumbers.E164)
	}
	return s
}

// countDigits returns how many decimal digits s contains.
func countDigits(s string) int {
	n := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n++
		}
	}
	return n
}
