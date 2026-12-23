// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package targets turns what Amass holds for a subject into the lists
// other tools are aimed with: names, addresses, networks, web addresses
// and host:port pairs, one to a line. A list holds only what an
// engagement's scope allows, when one is given, and says what it left
// out and why. It never lists a person, a mail address or an account.
package targets

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// What a list can hold, as -include names each.
const (
	Names     = "names"
	Addresses = "addresses"
	Networks  = "networks"
	URLs      = "urls"
	Services  = "services"
)

// kinds are what a list can hold, in the order they are documented.
var kinds = []string{Names, Addresses, Networks, URLs, Services}

// Kinds lists what a list can hold.
func Kinds() []string { return append([]string{}, kinds...) }

// Why a target was left out of a list.
const (
	LeftOut      = "out of scope"
	LeftUnlisted = "not in the scope file"
	LeftProvider = "not the subject's own"
	LeftNotTCP   = "not TCP"
	leftStale    = "not seen since "
)

// Options say what a list holds.
type Options struct {
	// Include names what the list holds, separated by commas, in the
	// order it is written; names when empty.
	Include string
	// Own leaves out the addresses a name points at that the subject does
	// not hold, such as a provider's.
	Own bool
	// Since leaves out the services last seen before it; zero keeps all.
	Since time.Time
	// Scope is the engagement's scope; nil allows everything.
	Scope *engagement.Scope
	// Origins give the number of the autonomous system that announces an
	// address or a network, by the item's label (lens.InventoryReport).
	Origins map[string]string
}

// Included reads Include: the kinds asked for, each once, in order.
func (o Options) Included() ([]string, error) {
	var out []string
	for _, word := range strings.Split(o.Include, ",") {
		word = strings.ToLower(strings.TrimSpace(word))
		known, have := false, false
		for _, k := range kinds {
			known = known || k == word
		}
		for _, k := range out {
			have = have || k == word
		}
		switch {
		case word == "" || have:
		case !known:
			return nil, fmt.Errorf("-include %q: a target list holds %s", word, strings.Join(kinds, ", "))
		default:
			out = append(out, word)
		}
	}
	if len(out) == 0 {
		out = []string{Names}
	}
	return out, nil
}

// Left is how many targets a list left out for one reason.
type Left struct {
	Reason string
	Count  int
}

// Endpoint is a TCP service a list holds: the host it was seen on, a name
// or an address, and its port.
type Endpoint struct {
	Host string
	Port int
	// ID is the ID of the service's inventory item, and LastSeen when the
	// service was last seen there.
	ID       string
	LastSeen time.Time
	// Addresses are the addresses the service can be reached at that the
	// list allows: the host itself when it is an address, and otherwise
	// each address the name points at. Which of a name's addresses
	// answered is not known.
	Addresses []netip.Addr
}

// List is a target list: its lines, how many are of each kind, and what
// was left out. Endpoints are its services, one for each of their lines.
type List struct {
	Lines     []string
	Kinds     []string
	Count     map[string]int
	Left      []Left
	Endpoints []Endpoint
	// Provider counts the addresses written that the subject does not
	// hold, such as a provider's that its names point at: kept unless
	// Own, and not the subject's to have scanned.
	Provider int
	// Unnamed counts the addresses written that no stored name points at:
	// they were found in the subject's own networks.
	Unnamed int
}

// Write writes the list, a target to a line.
func (l List) Write(w io.Writer) error {
	for _, line := range l.Lines {
		if _, err := io.WriteString(w, line+"\n"); err != nil {
			return err
		}
	}
	return nil
}

// builder makes one list.
type builder struct {
	opt Options
	// pointsAt are the addresses each name points at, by the name
	pointsAt map[string][]engagement.Address
	// provider are the addresses the subject does not hold, and kept
	// those of them written
	provider map[netip.Addr]bool
	kept     map[netip.Addr]bool
	// named are the addresses a name points at, and unnamed counts the
	// others written
	named   map[netip.Addr]bool
	unnamed int
	// endpoints are the services listed, by their line
	endpoints map[string]Endpoint
	// stale is why a service not seen since opt.Since is left out
	stale string
	left  map[string]int
}

// Judge gives the scope's verdict on a host of a subject, knowing the
// addresses its names point at and what announces them.
type Judge struct{ b *builder }

// NewJudge makes the judge of what held holds, for opt's scope.
func NewJudge(held inventory.Held, opt Options) Judge { return Judge{b: newBuilder(held, opt)} }

// Host is the verdict on a host, a name or an address. A name is out
// when an address it points at is.
func (j Judge) Host(host string) engagement.Verdict {
	return j.b.host(strings.Trim(strings.TrimSpace(host), "[]"))
}

// newBuilder reads what a list is judged by: where each name points and
// which addresses the subject does not hold.
func newBuilder(held inventory.Held, opt Options) *builder {
	b := &builder{opt: opt, pointsAt: map[string][]engagement.Address{}, left: map[string]int{},
		provider: map[netip.Addr]bool{}, kept: map[netip.Addr]bool{}, endpoints: map[string]Endpoint{},
		named: map[netip.Addr]bool{}}
	if !opt.Since.IsZero() {
		b.stale = leftStale + opt.Since.UTC().Format("2006-01-02")
	}
	for _, it := range held.Items {
		if a, err := netip.ParseAddr(it.Key); err == nil && it.Kind == inventory.Address && it.Derived {
			b.provider[a] = true
		}
		if it.Kind != inventory.Name {
			continue
		}
		for _, key := range it.Addresses {
			if a, err := netip.ParseAddr(key); err == nil {
				b.named[a] = true
				b.pointsAt[it.Key] = append(b.pointsAt[it.Key], b.address(a))
			}
		}
	}
	return b
}

// Build makes the list of what held holds that opt asks for and allows.
func Build(held inventory.Held, opt Options) (List, error) {
	included, err := opt.Included()
	if err != nil {
		return List{}, err
	}
	b := newBuilder(held, opt)
	out := List{Kinds: included, Count: map[string]int{}}
	for _, kind := range included {
		lines := b.lines(kind, held.Items)
		out.Count[kind] = len(lines)
		out.Lines = append(out.Lines, lines...)
		for _, line := range lines {
			if e, ok := b.endpoints[line]; ok && kind == Services {
				out.Endpoints = append(out.Endpoints, e)
			}
		}
	}
	out.Provider, out.Unnamed = len(b.kept), b.unnamed
	for _, reason := range []string{LeftOut, LeftUnlisted, LeftProvider, b.stale, LeftNotTCP} {
		if n := b.left[reason]; n > 0 {
			out.Left = append(out.Left, Left{Reason: reason, Count: n})
		}
	}
	return out, nil
}

// address is an address with the autonomous system that announces it.
func (b *builder) address(a netip.Addr) engagement.Address {
	a = a.Unmap()
	return engagement.Address{Addr: a, ASN: b.opt.Origins[a.String()]}
}

// allowed reports whether the scope allows a target, and counts one it
// does not.
func (b *builder) allowed(v engagement.Verdict) bool {
	switch v {
	case engagement.Out:
		b.left[LeftOut]++
	case engagement.Unlisted:
		b.left[LeftUnlisted]++
	}
	return v == engagement.In
}

// host is the scope's verdict on a host: a name or an address.
func (b *builder) host(host string) engagement.Verdict {
	if a, err := netip.ParseAddr(host); err == nil {
		return b.opt.Scope.Address(b.address(a))
	}
	return b.opt.Scope.Host(host, b.pointsAt[strings.ToLower(host)])
}

// reachedAt are the addresses a service on host can be listed under: the
// host itself when it is an address, and otherwise each address the name
// points at that the list allows.
func (b *builder) reachedAt(host string, addr netip.Addr) []netip.Addr {
	if addr.IsValid() {
		return []netip.Addr{addr}
	}
	var out []netip.Addr
	for _, a := range b.pointsAt[strings.ToLower(host)] {
		if (b.opt.Own && b.provider[a.Addr]) || b.opt.Scope.Address(a) != engagement.In {
			continue
		}
		if b.provider[a.Addr] {
			b.kept[a.Addr] = true
		}
		out = append(out, a.Addr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// lines are the targets of one kind, each once, in order.
func (b *builder) lines(kind string, items []inventory.Item) []string {
	type target struct {
		line string
		// addr and n order addresses, networks and ports as numbers
		addr netip.Addr
		n    int
	}
	var found []target
	seen := map[string]bool{}
	add := func(t target) {
		if !seen[t.line] {
			seen[t.line] = true
			found = append(found, t)
		}
	}
	for _, it := range items {
		switch {
		case kind == Names && it.Kind == inventory.Name && !it.Derived:
			if b.allowed(b.opt.Scope.Host(it.Key, b.pointsAt[it.Key])) {
				add(target{line: it.Key})
			}
		case kind == Addresses && it.Kind == inventory.Address:
			a, err := netip.ParseAddr(it.Key)
			switch {
			case err != nil:
			case b.opt.Own && it.Derived:
				b.left[LeftProvider]++
			case b.allowed(b.opt.Scope.Address(b.address(a))):
				if it.Derived {
					b.kept[a] = true
				} else if !b.named[a] {
					b.unnamed++
				}
				add(target{line: a.String(), addr: a})
			}
		case kind == Networks && it.Kind == inventory.Network && !it.Derived:
			p, err := netip.ParsePrefix(it.Key)
			if err == nil && b.allowed(b.opt.Scope.Network(p, b.opt.Origins[it.Key])) {
				add(target{line: p.String(), addr: p.Addr(), n: p.Bits()})
			}
		case kind == URLs && it.Kind == inventory.URL && !it.Derived:
			u, err := url.Parse(it.Label)
			if err == nil && u.Hostname() != "" && b.allowed(b.host(u.Hostname())) {
				add(target{line: it.Label})
			}
		case kind == Services && it.Kind == inventory.Service && !it.Derived:
			host, proto, port, ok := service(it.Key)
			switch {
			case !ok:
			case proto != "tcp":
				b.left[LeftNotTCP]++
			case !b.opt.Since.IsZero() && it.LastSeen.Before(b.opt.Since):
				b.left[b.stale]++
			case b.allowed(b.host(host)):
				a, _ := netip.ParseAddr(host)
				line := net.JoinHostPort(host, strconv.Itoa(port))
				if _, listed := b.endpoints[line]; !listed {
					b.endpoints[line] = Endpoint{Host: host, Port: port, ID: it.ID, LastSeen: it.LastSeen,
						Addresses: b.reachedAt(host, a)}
				}
				add(target{line: line, addr: a, n: port})
			}
		}
	}
	sort.SliceStable(found, func(i, j int) bool {
		x, y := found[i], found[j]
		switch {
		case x.addr.IsValid() != y.addr.IsValid():
			return y.addr.IsValid()
		case x.addr.IsValid() && x.addr != y.addr:
			return x.addr.Less(y.addr)
		case kind == Services && hostOf(x.line) != hostOf(y.line):
			return hostOf(x.line) < hostOf(y.line)
		case x.n != y.n:
			return x.n < y.n
		}
		return x.line < y.line
	})
	out := make([]string, len(found))
	for i, t := range found {
		out[i] = t.line
	}
	return out
}

// hostOf is the host of a host:port line.
func hostOf(line string) string {
	host, _, _ := net.SplitHostPort(line)
	return host
}

// service reads a service item's key, host:protocol:port.
func service(key string) (host, proto string, port int, ok bool) {
	i := strings.LastIndexByte(key, ':')
	if i <= 0 {
		return "", "", 0, false
	}
	port, err := strconv.Atoi(key[i+1:])
	j := strings.LastIndexByte(key[:i], ':')
	if err != nil || port < 1 || port > 65535 || j <= 0 {
		return "", "", 0, false
	}
	return key[:j], key[j+1 : i], port, true
}
