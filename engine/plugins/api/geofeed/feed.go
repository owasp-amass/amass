// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package geofeed

import (
	"bufio"
	"net/netip"
	"strings"
)

// line is one line of a geofeed (RFC 8805): a prefix and the country,
// region and city its owner says it is in. Any but the prefix may be empty.
type line struct {
	prefix  netip.Prefix
	country string
	region  string
	city    string
}

// feed is a parsed geofeed.
type feed []line

// parseFeed reads a geofeed: comma-separated lines of prefix, country,
// region, city and postal code, with # comments. A line whose prefix does
// not parse is skipped, as RFC 8805 asks.
func parseFeed(body string) feed {
	var out feed
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Split(text, ",")
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		p, err := netip.ParsePrefix(fields[0])
		if err != nil {
			continue
		}
		l := line{prefix: p.Masked()}
		if len(fields) > 1 {
			l.country = strings.ToUpper(fields[1])
		}
		if len(fields) > 2 {
			l.region = fields[2]
		}
		if len(fields) > 3 {
			l.city = fields[3]
		}
		out = append(out, l)
	}
	return out
}

// lookup returns the most specific line holding the address, among the lines
// within the network the feed was named for: a feed speaks only for the
// network whose registration names it (RFC 9632), so a line about another
// network is not taken.
func (f feed) lookup(addr netip.Addr, within netip.Prefix) (line, bool) {
	addr = addr.Unmap()
	var best line
	found := false
	for _, l := range f {
		if !l.prefix.Contains(addr) || !inside(l.prefix, within) {
			continue
		}
		if !found || l.prefix.Bits() > best.prefix.Bits() {
			best, found = l, true
		}
	}
	return best, found
}

// inside reports whether prefix p lies within network n.
func inside(p, n netip.Prefix) bool {
	return n.IsValid() && p.Bits() >= n.Bits() && n.Contains(p.Addr())
}
