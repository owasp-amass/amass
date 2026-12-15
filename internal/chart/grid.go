// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package chart

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// Bounds of the charts only the explorer draws.
const (
	gridHosts = 40
	gridPorts = 30
	maxDated  = 2000
)

// The values of a host's port in the hosts grid.
const (
	portExpected = 1
	portUnusual  = 2
)

// hostPorts is a grid of the hosts and the ports they offer services on,
// a port unusual for its service marked.
func hostPorts(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	r, err := lens.FindServices(ctx, g, schema, root, limits)
	if err != nil {
		return Chart{}, err
	}
	return cut(portGrid(r, root), r.Truncated, r.Reason), nil
}

// portGrid lays the services out: the hosts with the most ports first, and
// the ports most hosts offer first.
func portGrid(r lens.ServicesReport, root graph.Asset) Chart {
	cells := map[[2]string]int{}
	byHost := map[string]int{}
	byPort := map[string]int{}
	// the services behind each cell and each host
	cellIDs := map[[2]string]memberSet{}
	hostIDs := memberSet{}
	for _, s := range r.Services {
		unusual := map[string]bool{}
		for _, p := range s.UnusualPorts {
			unusual[portNumber(p)] = true
		}
		for _, e := range s.Endpoints {
			i := strings.LastIndex(e, ":")
			if i <= 0 {
				continue
			}
			host, port := e[:i], e[i+1:]
			k := [2]string{host, port}
			v := portExpected
			if unusual[port] {
				v = portUnusual
			}
			if cells[k] == 0 {
				byHost[host]++
				byPort[port]++
				cellIDs[k] = memberSet{}
			}
			cells[k] = max(cells[k], v)
			cellIDs[k].add("", s.Service.ID)
			hostIDs.add(host, s.Service.ID)
		}
	}
	hosts := ranked(byHost, gridHosts)
	ports := ranked(byPort, gridPorts)
	sort.SliceStable(ports, func(i, j int) bool { return lessPort(ports[i], ports[j]) })

	c := Chart{Title: title("Ports by host", root), Unit: "ports",
		Matrix: &Matrix{Rows: hosts, Columns: ports, Cells: [][3]int{},
			Legend: map[int]string{portExpected: "a port the service is expected on",
				portUnusual: "a port unusual for the service"}}}
	if len(byHost) > len(hosts) || len(byPort) > len(ports) {
		c.Subtitle = fmt.Sprintf("the %d hosts with the most ports of %d, and the %d ports most offered of %d",
			len(hosts), len(byHost), len(ports), len(byPort))
	}
	row := index(hosts)
	col := index(ports)
	type cell struct {
		at      [3]int
		members []string
	}
	var list []cell
	for k, v := range cells {
		if y, ok := row[k[0]]; ok {
			if x, ok := col[k[1]]; ok {
				list = append(list, cell{at: [3]int{x, y, v}, members: cellIDs[k][""]})
			}
		}
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i].at, list[j].at
		if a[1] != b[1] {
			return a[1] < b[1]
		}
		return a[0] < b[0]
	})
	for _, l := range list {
		c.Matrix.Cells = append(c.Matrix.Cells, l.at)
		c.Matrix.CellMembers = append(c.Matrix.CellMembers, l.members)
	}
	c.Matrix.RowMembers = hostIDs.of(hosts)
	return c
}

// portNumber is a port without its protocol ("443/tcp" is 443).
func portNumber(p string) string {
	return strings.SplitN(p, "/", 2)[0]
}

// lessPort orders ports by number, names after numbers.
func lessPort(a, b string) bool {
	var x, y int
	_, ea := fmt.Sscanf(a, "%d", &x)
	_, eb := fmt.Sscanf(b, "%d", &y)
	switch {
	case ea == nil && eb == nil:
		return x < y
	case ea == nil:
		return true
	case eb == nil:
		return false
	}
	return a < b
}

// ranked are the keys of the largest counts, at most n of them.
func ranked(m map[string]int, n int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys[:min(n, len(keys))]
}

func index(list []string) map[string]int {
	out := make(map[string]int, len(list))
	for i, s := range list {
		out[s] = i
	}
	return out
}

// expiry is when each certificate expires, by the authority that issued it.
func expiry(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) (Chart, error) {
	r, err := lens.FindCertificates(ctx, g, schema, root, limits)
	if err != nil {
		return Chart{}, err
	}
	return cut(expiryDates(r.Expiries, root), r.Truncated, r.Reason), nil
}

// expiryDates are the certificates' dates, the soonest first.
func expiryDates(list []lens.CertificateExpiry, root graph.Asset) Chart {
	sorted := append([]lens.CertificateExpiry(nil), list...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].NotAfter.Before(sorted[j].NotAfter) })
	c := Chart{Title: title("When its certificates expire", root), Unit: "certificates",
		WarnDays: lens.CertificateExpiryWarningDays(), Dates: []Dated{}}
	if len(sorted) > maxDated {
		c.Subtitle = fmt.Sprintf("the %d that expire soonest of %d", maxDated, len(sorted))
		sorted = sorted[:maxDated]
	}
	for _, e := range sorted {
		label := e.Subject
		if label == "" {
			label = e.ID
		}
		c.Dates = append(c.Dates, Dated{Label: label, Group: e.Issuer, Date: e.NotAfter.UTC().Format(time.DateOnly),
			ID: e.ID})
	}
	return c
}
