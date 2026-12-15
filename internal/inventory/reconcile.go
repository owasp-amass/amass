// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// Held is what Amass holds for a subject, to compare an inventory with.
type Held struct {
	// Items are the subject's assets, and those known only through them
	// (Item.Derived).
	Items []Item
	// Domains are the subject's domains and Networks its networks: a name
	// under none of the domains, or an address in none of the networks,
	// that Amass does not hold is outside the subject, not missing.
	Domains  []string
	Networks []netip.Prefix
	// Owners are the organizations the subject's assets are attributed
	// to, by name.
	Owners []string
}

// Options say how an inventory is compared.
type Options struct {
	// Since is the time compared with: an asset Amass has not seen since
	// then is not seen. Zero compares with everything stored.
	Since time.Time
	// Retired are the statuses, in lower case, that say an asset is out
	// of use; nil is DefaultRetired.
	Retired []string
}

// DefaultRetired are the statuses that say an asset is out of use, as
// asset and network inventories write them.
var DefaultRetired = []string{"retired", "decommissioned", "decommissioning", "disposed", "removed", "deprecated",
	"absent", "stolen"}

// Summary counts what a comparison found.
type Summary struct {
	// Rows and Unread are the inventory's rows and those naming no asset.
	Rows   int `json:"rows"`
	Unread int `json:"rows_unread"`
	// Listed is how many assets the inventory lists and Held how many
	// Amass holds for the subject, of the kinds compared.
	Listed int `json:"inventory_assets"`
	Held   int `json:"amass_assets"`
	// Agree is how many both have with nothing to say against the other.
	Agree int `json:"agree"`
	// Outside is how many the inventory lists that are not the subject's.
	Outside int `json:"outside_subject"`
	// Stale is how many Amass holds that it has not seen in the time
	// compared and the inventory does not list: they are left out.
	Stale int `json:"amass_not_seen_since"`
	// Compared are the kinds compared, and Skipped the kinds Amass holds
	// that the inventory lists none of, so they could not be.
	Compared []Kind `json:"kinds_compared"`
	Skipped  []Kind `json:"kinds_not_in_inventory,omitempty"`
	// Differences counts the differences, by what they are.
	Differences map[string]int `json:"differences"`
}

// Reconcile compares an inventory with what Amass holds and returns the
// differences, the disagreements first. The records carry no subject and
// no time: whoever asks adds them.
func Reconcile(inv File, held Held, opt Options) ([]export.Difference, Summary) {
	retiredWords := opt.Retired
	if retiredWords == nil {
		retiredWords = DefaultRetired
	}
	retired := func(it Item) bool {
		if len(it.Statuses) == 0 {
			return false
		}
		for _, s := range it.Statuses {
			out := false
			for _, word := range retiredWords {
				out = out || s == word
			}
			if !out {
				return false
			}
		}
		return true
	}
	seen := func(it Item) bool {
		return opt.Since.IsZero() || it.LastSeen.IsZero() || !it.LastSeen.Before(opt.Since)
	}

	// what Amass holds, by kind and key; a name and a domain are the same
	// thing written in two columns
	type slot struct {
		kind Kind
		key  string
	}
	same := func(k Kind) Kind {
		if k == Domain {
			return Name
		}
		return k
	}
	index := map[slot]int{}
	for i, it := range held.Items {
		for _, key := range append([]string{it.Key}, it.Alt...) {
			s := slot{same(it.Kind), key}
			// the subject's own asset is preferred to one known through it
			if j, ok := index[s]; !ok || (held.Items[j].Derived && !it.Derived) {
				index[s] = i
			}
		}
	}
	listed := map[Kind]bool{}
	for _, it := range inv.Items {
		listed[it.Kind] = true
	}
	compared := func(k Kind) bool { return listed[k] || (k == Domain && listed[Name]) }
	owners := map[string]bool{}
	for _, o := range held.Owners {
		if key, ok := OrganizationKey(o); ok {
			owners[key] = true
		}
	}

	sum := Summary{Rows: inv.Rows, Unread: inv.Unread, Listed: len(inv.Items), Differences: map[string]int{}}
	var out []export.Difference
	add := func(d export.Difference) {
		d.Schema = export.DifferenceSchema
		sum.Differences[d.Difference]++
		out = append(out, d)
	}
	base := func(it Item, h *Item) export.Difference {
		d := export.Difference{Kind: string(it.Kind), Asset: it.Label, AssetType: OAMType(it.Kind), Row: it.Row,
			Approximate: Approximate(it.Kind)}
		if h != nil {
			d.AssetType, d.AssetID, d.LastSeen = h.Type, h.ID, stamp(h.LastSeen)
		}
		return d
	}

	// a row is the subject's when Amass holds something it names, it names
	// something under the subject's domains or in its networks, or it is
	// an address or a network of an inventory that holds only the
	// subject's
	inside := map[int]bool{}
	named := map[int]bool{}
	for _, it := range inv.Items {
		owned := inv.Owned && (it.Kind == Address || it.Kind == Network)
		if _, ok := index[slot{same(it.Kind), it.Key}]; ok || owned || held.contains(it) {
			inside[it.Row] = true
		}
		named[it.Row] = named[it.Row] || it.Kind == Name
	}

	matched := map[slot]bool{}
	for _, it := range inv.Items {
		i, ok := index[slot{same(it.Kind), it.Key}]
		if !ok {
			switch {
			case retired(it):
				// out of use and not seen: as it should be
				sum.Agree++
			case it.Kind == Address && named[it.Row]:
				// said of its name, which is compared
			case located(it.Kind) && !inside[it.Row]:
				sum.Outside++
			default:
				d := base(it, nil)
				d.Difference, d.Reason = export.DifferenceNotSeen, export.ReasonNever
				add(d)
			}
			continue
		}
		h := held.Items[i]
		matched[slot{same(it.Kind), it.Key}] = true
		if !seen(h) {
			if retired(it) {
				sum.Agree++
				continue
			}
			d := base(it, &h)
			d.Difference, d.Reason = export.DifferenceNotSeen, export.ReasonNotSince
			add(d)
			continue
		}

		differs := false
		if retired(it) {
			d := base(it, &h)
			d.Difference, d.Reason = export.DifferenceDisagree, export.ReasonRetired
			d.Inventory, d.Amass, d.Approximate = strings.Join(it.Statuses, ", "), strings.TrimSpace("seen "+stamp(h.LastSeen)), false
			add(d)
			differs = true
		}
		if len(it.Addresses) > 0 && len(h.Addresses) > 0 && !overlap(it.Addresses, h.Addresses) {
			d := base(it, &h)
			d.Difference, d.Reason = export.DifferenceDisagree, export.ReasonAddresses
			d.Inventory, d.Amass = strings.Join(it.Addresses, " "), strings.Join(h.Addresses, " ")
			add(d)
			differs = true
		}
		if it.Kind == Software && it.Version != "" && len(h.Versions) > 0 && !versionAmong(it.Version, h.Versions) {
			d := base(it, &h)
			d.Difference, d.Reason, d.Approximate = export.DifferenceDisagree, export.ReasonVersion, true
			d.Inventory, d.Amass = it.Version, strings.Join(h.Versions, ", ")
			add(d)
			differs = true
		}
		if it.Kind == Certificate && !it.Expires.IsZero() && !h.Expires.IsZero() &&
			absDuration(it.Expires.Sub(h.Expires)) > expiryTolerance {
			d := base(it, &h)
			d.Difference, d.Reason = export.DifferenceDisagree, export.ReasonExpiry
			d.Inventory, d.Amass = it.Expires.UTC().Format(time.DateOnly), h.Expires.UTC().Format(time.DateOnly)
			add(d)
			differs = true
		}
		if key, ok := OrganizationKey(it.Owner); ok && len(owners) > 0 && !h.Derived && !owners[key] &&
			it.Kind != Organization {
			d := base(it, &h)
			d.Difference, d.Reason, d.Approximate = export.DifferenceDisagree, export.ReasonOwner, true
			d.Inventory, d.Amass = it.Owner, strings.Join(held.Owners, "; ")
			add(d)
			differs = true
		}
		if !differs {
			sum.Agree++
		}
	}

	skipped := map[Kind]bool{}
	reported := map[slot]bool{}
	for _, h := range held.Items {
		if h.Derived {
			continue
		}
		if !compared(h.Kind) {
			skipped[h.Kind] = true
			continue
		}
		// a name Amass holds as a host and as a domain is one asset
		s := slot{same(h.Kind), h.Key}
		if reported[s] {
			continue
		}
		reported[s] = true
		sum.Held++
		known := matched[s]
		for _, key := range h.Alt {
			known = known || matched[slot{same(h.Kind), key}]
		}
		if known {
			continue
		}
		if !seen(h) {
			sum.Stale++
			continue
		}
		d := base(h, &h)
		d.Row = 0
		d.Difference = export.DifferenceUnknown
		add(d)
	}
	for _, k := range Kinds() {
		if listed[k] {
			sum.Compared = append(sum.Compared, k)
		} else if skipped[k] {
			sum.Skipped = append(sum.Skipped, k)
		}
	}

	rank := map[string]int{export.DifferenceDisagree: 0, export.DifferenceUnknown: 1, export.DifferenceNotSeen: 2}
	order := map[string]int{}
	for i, k := range Kinds() {
		order[string(k)] = i
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if rank[a.Difference] != rank[b.Difference] {
			return rank[a.Difference] < rank[b.Difference]
		}
		if order[a.Kind] != order[b.Kind] {
			return order[a.Kind] < order[b.Kind]
		}
		return a.Asset < b.Asset
	})
	return out, sum
}

// located reports whether a kind of asset says where it is, so that one
// Amass does not hold can be told to be outside the subject: a name, a web
// address and a service by their host, an address and a network by the
// subject's networks. A serial number or an account ID says nothing.
func located(k Kind) bool {
	switch k {
	case Name, Address, Network, Service, URL:
		return true
	}
	return false
}

// contains reports whether an asset is under one of the subject's domains
// or in one of its networks.
func (h Held) contains(it Item) bool {
	host := it.Key
	switch it.Kind {
	case Name, Address:
	case Network:
		p, err := netip.ParsePrefix(it.Key)
		if err != nil {
			return false
		}
		for _, n := range h.Networks {
			if n.Overlaps(p) {
				return true
			}
		}
		return false
	case Service:
		// host:protocol:port
		for i := 0; i < 2; i++ {
			if j := strings.LastIndexByte(host, ':'); j > 0 {
				host = host[:j]
			}
		}
	case URL:
		_, rest, _ := strings.Cut(it.Key, "://")
		host, _, _ = strings.Cut(rest, "/")
		if a, err := netip.ParseAddrPort(host); err == nil {
			host = a.Addr().String()
		} else if j := strings.LastIndexByte(host, ':'); j > 0 && !strings.HasSuffix(host, "]") {
			host = host[:j]
		}
		host = strings.Trim(host, "[]")
	default:
		return false
	}

	if a, err := netip.ParseAddr(host); err == nil {
		for _, n := range h.Networks {
			if n.Contains(a) {
				return true
			}
		}
		return false
	}
	for _, d := range h.Domains {
		if d = strings.ToLower(strings.TrimSuffix(d, ".")); host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// expiryTolerance is how far apart two expiry times may be and be the
// same: an inventory that writes a date without a time, or in its own
// time zone, is a day off at most.
const expiryTolerance = 36 * time.Hour

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// versionAmong reports whether a version an inventory gives is one of
// the versions Amass sees: the same, or one written to fewer places
// ("1.24" and "1.24.0"), or with a build after it ("1.18.0-1ubuntu").
// Versions an inventory gives separated by commas are each tried.
func versionAmong(v string, seen []string) bool {
	if list := strings.Split(v, ","); len(list) > 1 {
		for _, one := range list {
			if strings.TrimSpace(one) != "" && versionAmong(one, seen) {
				return true
			}
		}
		return false
	}
	norm := func(s string) string { return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "v") }
	v = norm(v)
	for _, s := range seen {
		s = norm(s)
		if v == s {
			return true
		}
		for _, sep := range []string{".", "-", "+", "~"} {
			if strings.HasPrefix(s, v+sep) || strings.HasPrefix(v, s+sep) {
				return true
			}
		}
	}
	return false
}

// VersionOf is the version a product's name carries after it: "1.18.0"
// for "nginx 1.18.0"; "" for a name that carries none.
func VersionOf(name string) string {
	f := strings.Fields(name)
	for i, word := range f {
		if i > 0 && word[0] >= '0' && word[0] <= '9' {
			return strings.Join(f[i:], " ")
		}
	}
	return ""
}

func overlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// stamp is a time as records give it (RFC 3339, UTC), or nothing for no
// time.
func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
