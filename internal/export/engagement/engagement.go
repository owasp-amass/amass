// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package engagement reads an engagement's scope file: what a test may
// touch, what it may not, and between which dates. The exports that aim
// other tools at a subject (amass export targets) write only what the
// file allows. It is not the configuration's scope block, which says what
// an enumeration may investigate.
//
//	name: Q1 external test
//	from: 2026-12-01
//	until: 2026-12-19
//	in:
//	  - owasp.org
//	  - "*.owasp.org"
//	  - 192.0.2.0/24
//	  - AS64496
//	out:
//	  - dev.owasp.org
//	  - 192.0.2.128/25
//
// A name is that one name; *.name is every name under it. Out always
// wins: a name that an out entry names, or that points at an address an
// out entry covers, is out whatever in says. When the file has in
// entries, a name is in only when one names it and an address only when
// one covers it, by address, network or autonomous system: a name that
// is in does not bring the addresses it points at.
package engagement

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/inventory"
	"gopkg.in/yaml.v3"
)

// maxFile is the most of a scope file that is read.
const maxFile = 1 << 20

// Verdict is what a scope says of a name, an address or a network.
type Verdict int

const (
	// In: the test may touch it. Everything is in when there is no scope.
	In Verdict = iota
	// Out: an out entry covers it.
	Out
	// Unlisted: the file has in entries and none covers it.
	Unlisted
)

// Address is an address and the number of the autonomous system that
// announces it, when that is known.
type Address struct {
	Addr netip.Addr
	ASN  string
}

// Scope is what an engagement may touch. A nil Scope allows everything.
type Scope struct {
	// Name is what the file calls the engagement, when it names it.
	Name string
	// From and Until are when the engagement starts and when it is over;
	// zero when the file does not say.
	From, Until time.Time
	// from and until are the dates as the file writes them
	from, until string
	in, out     rules
}

// rules are the entries of an in or an out list.
type rules struct {
	names map[string]bool
	// under are the names every name under which is covered, each with
	// the dot before it (".owasp.org")
	under []string
	// nets are the networks, and each address as a network of one
	nets []netip.Prefix
	asns map[string]bool
}

// file is a scope file as it is written.
type file struct {
	Name  string   `yaml:"name"`
	From  string   `yaml:"from"`
	Until string   `yaml:"until"`
	In    []string `yaml:"in"`
	Out   []string `yaml:"out"`
}

// Read reads the scope file at path. A date without a time is a day of
// the local time zone.
func Read(path string) (*Scope, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the scope file: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	_ = f.Close()
	if err == nil && len(data) > maxFile {
		err = errors.New("it is larger than a scope file can be")
	}
	var s *Scope
	if err == nil {
		s, err = Parse(data, time.Local)
	}
	if err != nil {
		return nil, fmt.Errorf("the scope file %s: %w", path, err)
	}
	return s, nil
}

// Parse reads a scope file's text. A date without a time is a day of loc.
// A key the file does not have is refused, so that a misspelled out list
// is not read as no out list.
func Parse(data []byte, loc *time.Location) (*Scope, error) {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("it is read as name, from, until, in and out: %w", err)
	}
	s := &Scope{Name: strings.TrimSpace(f.Name), from: strings.TrimSpace(f.From), until: strings.TrimSpace(f.Until)}
	var err error
	if s.From, err = day(s.from, loc, false); err != nil {
		return nil, fmt.Errorf("from: %w", err)
	}
	if s.Until, err = day(s.until, loc, true); err != nil {
		return nil, fmt.Errorf("until: %w", err)
	}
	if !s.From.IsZero() && !s.Until.IsZero() && !s.From.Before(s.Until) {
		return nil, errors.New("until is before from")
	}
	if s.in, err = readRules(f.In); err != nil {
		return nil, fmt.Errorf("in: %w", err)
	}
	if s.out, err = readRules(f.Out); err != nil {
		return nil, fmt.Errorf("out: %w", err)
	}
	if s.in.empty() && s.out.empty() && s.From.IsZero() && s.Until.IsZero() {
		return nil, errors.New("it names nothing in or out, and no dates")
	}
	return s, nil
}

// day reads a date (2026-12-01), a day of loc, or an RFC 3339 time. The
// end of a date is the end of its day.
func day(v string, loc *time.Location, end bool) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	t, err := time.ParseInLocation("2006-01-02", v, loc)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is not a date (2026-12-01) or an RFC 3339 time", v)
	}
	if end {
		t = t.AddDate(0, 0, 1)
	}
	return t, nil
}

// Open refuses a time outside the engagement's dates, and says which.
func (s *Scope) Open(now time.Time) error {
	if s == nil {
		return nil
	}
	who := "the engagement"
	if s.Name != "" {
		who = "the engagement " + s.Name
	}
	switch {
	case !s.From.IsZero() && now.Before(s.From):
		return fmt.Errorf("%s has not started: its scope file gives from %s", who, s.from)
	case !s.Until.IsZero() && !now.Before(s.Until):
		return fmt.Errorf("%s is over: its scope file gives until %s", who, s.until)
	}
	return nil
}

// NamesSystems reports whether an entry names an autonomous system, so
// that what announces each address is worth reading.
func (s *Scope) NamesSystems() bool {
	return s != nil && (len(s.in.asns) > 0 || len(s.out.asns) > 0)
}

// Host is the verdict on a host name, given the addresses it points at.
func (s *Scope) Host(name string, pointsAt []Address) Verdict {
	if s == nil {
		return In
	}
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if s.out.name(name) {
		return Out
	}
	for _, a := range pointsAt {
		if s.out.address(a) {
			return Out
		}
	}
	if s.in.empty() || s.in.name(name) {
		return In
	}
	return Unlisted
}

// Address is the verdict on an address.
func (s *Scope) Address(a Address) Verdict {
	switch {
	case s == nil:
		return In
	case s.out.address(a):
		return Out
	case s.in.empty() || s.in.address(a):
		return In
	}
	return Unlisted
}

// Network is the verdict on a network that the autonomous system asn
// announces ("" when that is not known). A network any part of which is
// out is out; it is in when an in entry covers all of it.
func (s *Scope) Network(p netip.Prefix, asn string) Verdict {
	if s == nil {
		return In
	}
	p = p.Masked()
	if s.out.asns[asn] {
		return Out
	}
	for _, o := range s.out.nets {
		if o.Overlaps(p) {
			return Out
		}
	}
	if s.in.empty() || s.in.asns[asn] {
		return In
	}
	for _, i := range s.in.nets {
		if i.Bits() <= p.Bits() && i.Contains(p.Addr()) {
			return In
		}
	}
	return Unlisted
}

// Entries are the entries of a scope file's list, each kind in order.
type Entries struct {
	// Names are the names an entry names, and Under those every name
	// under which an entry covers (*.name, without the "*.").
	Names, Under []string
	// Networks are the networks, and each address as a network of one.
	Networks []netip.Prefix
	// Systems are the numbers of the autonomous systems.
	Systems []string
}

// Excluded gives the entries of the out list, for a tool that keeps its
// own list of what not to touch.
func (s *Scope) Excluded() Entries {
	if s == nil {
		return Entries{}
	}
	var e Entries
	for name := range s.out.names {
		e.Names = append(e.Names, name)
	}
	for _, suffix := range s.out.under {
		e.Under = append(e.Under, strings.TrimPrefix(suffix, "."))
	}
	for number := range s.out.asns {
		e.Systems = append(e.Systems, number)
	}
	e.Networks = append(e.Networks, s.out.nets...)
	sort.Strings(e.Names)
	sort.Strings(e.Under)
	sort.Strings(e.Systems)
	sort.Slice(e.Networks, func(i, j int) bool {
		if c := e.Networks[i].Addr().Compare(e.Networks[j].Addr()); c != 0 {
			return c < 0
		}
		return e.Networks[i].Bits() < e.Networks[j].Bits()
	})
	return e
}

func (r rules) empty() bool {
	return len(r.names) == 0 && len(r.under) == 0 && len(r.nets) == 0 && len(r.asns) == 0
}

func (r rules) name(name string) bool {
	if r.names[name] {
		return true
	}
	for _, suffix := range r.under {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func (r rules) address(a Address) bool {
	if r.asns[a.ASN] {
		return true
	}
	addr := a.Addr.Unmap()
	for _, n := range r.nets {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

// readRules reads the entries of a list: a name, *.name, an address, a
// range of addresses (192.0.2.10-192.0.2.20), a network or an
// autonomous system's number (AS64496).
func readRules(entries []string) (rules, error) {
	r := rules{names: map[string]bool{}, asns: map[string]bool{}}
	for _, entry := range entries {
		v := strings.ToLower(strings.TrimSpace(entry))
		if first, last, ok := addressRange(v); ok {
			if first.Is4() != last.Is4() || first.Compare(last) > 0 {
				return r, fmt.Errorf("%q: a range runs from an address to a later one of the same version", entry)
			}
			r.nets = append(r.nets, rangeNetworks(first, last)...)
			continue
		}
		switch {
		case v == "":
			return r, errors.New("an entry is empty")
		case strings.Trim(v, "0123456789") == "":
			return r, fmt.Errorf("%q: an autonomous system's number is written AS%s", entry, v)
		case strings.HasPrefix(v, "as") && strings.Trim(v[2:], "0123456789") == "":
			n, ok := inventory.ASNKey(v)
			if !ok {
				return r, fmt.Errorf("%q is not an autonomous system's number", entry)
			}
			r.asns[n] = true
		case strings.Contains(v, "/") || strings.Contains(v, ":"):
			if strings.Contains(v, "://") {
				return r, fmt.Errorf("%q: a web address is not an entry; name its host", entry)
			}
			p, err := netip.ParsePrefix(v)
			if err != nil {
				a, aerr := netip.ParseAddr(v)
				if aerr != nil || a.Zone() != "" {
					return r, fmt.Errorf("%q is not an address or a network (192.0.2.0/24); a name is written "+
						"without a port or a path", entry)
				}
				p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
			}
			r.nets = append(r.nets, p.Masked())
		default:
			if a, err := netip.ParseAddr(v); err == nil {
				r.nets = append(r.nets, netip.PrefixFrom(a, a.BitLen()))
				continue
			}
			under := strings.HasPrefix(v, "*.")
			name, ok := inventory.NameKey(strings.TrimPrefix(v, "*."))
			last := name[strings.LastIndexByte(name, '.')+1:]
			if !ok || strings.Trim(last, "0123456789") == "" {
				return r, fmt.Errorf("%q is not a name, *.name, an address, a range of addresses, a network or an "+
					"AS number", entry)
			}
			if under {
				r.under = append(r.under, "."+name)
			} else {
				r.names[name] = true
			}
		}
	}
	return r, nil
}

// addressRange reads an entry that is a range of addresses, the first
// and the last with a dash between them.
func addressRange(v string) (first, last netip.Addr, ok bool) {
	a, b, found := strings.Cut(v, "-")
	if !found {
		return first, last, false
	}
	first, err := netip.ParseAddr(strings.TrimSpace(a))
	if err != nil || first.Zone() != "" {
		return first, last, false
	}
	last, err = netip.ParseAddr(strings.TrimSpace(b))
	if err != nil || last.Zone() != "" {
		return first, last, false
	}
	return first.Unmap(), last.Unmap(), true
}

// rangeNetworks are the fewest networks that cover the addresses from
// first to last and no other.
func rangeNetworks(first, last netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for {
		bits := first.BitLen()
		for bits > 0 {
			wider := netip.PrefixFrom(first, bits-1).Masked()
			if wider.Addr() != first || lastAddress(wider).Compare(last) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(first, bits)
		out = append(out, p)
		end := lastAddress(p)
		if end.Compare(last) >= 0 {
			return out
		}
		first = end.Next()
	}
}

// lastAddress is the last address of a network.
func lastAddress(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := range b {
		host := p.Bits() - i*8
		switch {
		case host <= 0:
			b[i] = 0xff
		case host < 8:
			b[i] |= byte(0xff >> host)
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
