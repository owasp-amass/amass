// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package nmap writes the services Amass holds for a subject in Nmap's
// XML output format, which the tools that keep a test's hosts and
// services import. The format is built around addresses, so a service
// seen through a name is listed under each address the name points at,
// with the name as the host's; which of them answered is not known. A
// port's state says it was open when Amass last saw it: nothing is
// scanned. The format allows no scanner but nmap to be named, so the
// file says who wrote it in its first lines and in args.
package nmap

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export/targets"
)

// outputVersion is the version of Nmap's XML output format written.
const outputVersion = "1.05"

// notice is the comment the file begins with.
const notice = "Written by OWASP Amass (amass export nmap), not by Nmap. Each port was open when Amass last saw " +
	"it and has not been scanned now. A service seen through a name is listed under each address the name " +
	"points at."

// names are Nmap's names for the kinds of service Amass stores.
var names = map[string]string{"web-service": "http", "ssh": "ssh", "smtp": "smtp", "ftp": "ftp", "pop3": "pop3",
	"imap": "imap"}

// Detail is what is known of a service beyond where it listens.
type Detail struct {
	// Type is the kind of service as Amass stores it (web-service, ssh).
	Type string
	// Product and Version are the software identified, when it was.
	Product, Version string
	// TLS reports a service that presented a certificate.
	TLS bool
}

// Input is what a file is written from.
type Input struct {
	// Args is the command recorded in the file, and Version Amass's.
	Args, Version string
	// At is when the file is written.
	At time.Time
	// Endpoints are the services (targets.List), and Details what is
	// known of each, by the endpoint's ID.
	Endpoints []targets.Endpoint
	Details   map[string]Detail
}

// Run is a file to write: its hosts, and what it could not hold.
type Run struct {
	doc run
	// Hosts and Ports count what the file holds. Unplaced counts the
	// services with no address to list them under.
	Hosts, Ports, Unplaced int
}

type run struct {
	XMLName   xml.Name `xml:"nmaprun"`
	Scanner   string   `xml:"scanner,attr"`
	Args      string   `xml:"args,attr"`
	Start     int64    `xml:"start,attr"`
	StartStr  string   `xml:"startstr,attr"`
	Version   string   `xml:"version,attr"`
	OutputVer string   `xml:"xmloutputversion,attr"`
	Verbose   level    `xml:"verbose"`
	Debugging level    `xml:"debugging"`
	Hosts     []host   `xml:"host"`
	Stats     stats    `xml:"runstats"`
}

type level struct {
	Level int `xml:"level,attr"`
}

type host struct {
	Start     int64      `xml:"starttime,attr,omitempty"`
	End       int64      `xml:"endtime,attr,omitempty"`
	Status    state      `xml:"status"`
	Address   address    `xml:"address"`
	Hostnames []hostname `xml:"hostnames>hostname"`
	Ports     []port     `xml:"ports>port"`
}

type state struct {
	State     string `xml:"state,attr"`
	Reason    string `xml:"reason,attr"`
	ReasonTTL int    `xml:"reason_ttl,attr"`
}

type address struct {
	Addr string `xml:"addr,attr"`
	Type string `xml:"addrtype,attr"`
}

type hostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type port struct {
	Protocol string   `xml:"protocol,attr"`
	ID       int      `xml:"portid,attr"`
	State    state    `xml:"state"`
	Service  *service `xml:"service"`
}

type service struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr,omitempty"`
	Version string `xml:"version,attr,omitempty"`
	Tunnel  string `xml:"tunnel,attr,omitempty"`
	Method  string `xml:"method,attr"`
	Conf    int    `xml:"conf,attr"`
}

type stats struct {
	Finished finished `xml:"finished"`
	Hosts    counts   `xml:"hosts"`
}

type finished struct {
	Time    int64  `xml:"time,attr"`
	TimeStr string `xml:"timestr,attr"`
	Elapsed int    `xml:"elapsed,attr"`
	Summary string `xml:"summary,attr"`
	Exit    string `xml:"exit,attr"`
}

type counts struct {
	Up    int `xml:"up,attr"`
	Down  int `xml:"down,attr"`
	Total int `xml:"total,attr"`
}

// Build gathers the services by the address each is listed under.
func Build(in Input) Run {
	type listed struct {
		names map[string]bool
		ports map[int]targets.Endpoint
		seen  time.Time
	}
	hosts := map[netip.Addr]*listed{}
	out := Run{}
	for _, e := range in.Endpoints {
		if len(e.Addresses) == 0 {
			out.Unplaced++
			continue
		}
		_, perr := netip.ParseAddr(e.Host)
		for _, a := range e.Addresses {
			h := hosts[a]
			if h == nil {
				h = &listed{names: map[string]bool{}, ports: map[int]targets.Endpoint{}}
				hosts[a] = h
			}
			if perr != nil {
				h.names[e.Host] = true
			}
			// a port seen on the address itself says more of it than one
			// seen through a name
			if have, ok := h.ports[e.Port]; !ok || (perr == nil && have.Host != e.Host) {
				h.ports[e.Port] = e
			}
			if e.LastSeen.After(h.seen) {
				h.seen = e.LastSeen
			}
		}
	}

	addrs := make([]netip.Addr, 0, len(hosts))
	for a := range hosts {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	at := in.At.UTC()
	doc := run{Scanner: "nmap", Args: in.Args, Start: at.Unix(), StartStr: at.Format(time.ANSIC),
		Version: "amass " + in.Version, OutputVer: outputVersion}
	for _, a := range addrs {
		h := hosts[a]
		entry := host{Status: state{State: "up", Reason: "user-set"}, Address: address{Addr: a.String(), Type: "ipv4"}}
		if a.Is6() {
			entry.Address.Type = "ipv6"
		}
		if !h.seen.IsZero() {
			entry.Start, entry.End = h.seen.Unix(), h.seen.Unix()
		}
		for name := range h.names {
			entry.Hostnames = append(entry.Hostnames, hostname{Name: name, Type: "user"})
		}
		sort.Slice(entry.Hostnames, func(i, j int) bool { return entry.Hostnames[i].Name < entry.Hostnames[j].Name })
		for number, e := range h.ports {
			entry.Ports = append(entry.Ports, port{Protocol: "tcp", ID: number,
				State: state{State: "open", Reason: "amass"}, Service: describe(in.Details[e.ID])})
		}
		sort.Slice(entry.Ports, func(i, j int) bool { return entry.Ports[i].ID < entry.Ports[j].ID })
		out.Ports += len(entry.Ports)
		doc.Hosts = append(doc.Hosts, entry)
	}
	out.Hosts = len(doc.Hosts)
	doc.Stats = stats{
		Finished: finished{Time: at.Unix(), TimeStr: at.Format(time.ANSIC), Exit: "success",
			Summary: fmt.Sprintf("OWASP Amass wrote %d hosts and %d open ports from its database at %s; nothing was "+
				"scanned", out.Hosts, out.Ports, at.Format(time.RFC3339))},
		Hosts: counts{Up: out.Hosts, Total: out.Hosts},
	}
	out.doc = doc
	return out
}

// describe is the service element of a port: Nmap's name for the kind of
// service, and the software identified. A kind Nmap has no name for is
// left to the tool that reads the file.
func describe(d Detail) *service {
	name, ok := names[d.Type]
	if !ok {
		return nil
	}
	s := &service{Name: name, Product: d.Product, Version: d.Version, Method: "probed", Conf: 10}
	if d.TLS {
		s.Tunnel = "ssl"
	}
	return s
}

// Write writes the file.
func (r Run) Write(w io.Writer) error {
	if _, err := io.WriteString(w, xml.Header+"<!DOCTYPE nmaprun>\n<!-- "+notice+" -->\n"); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(r.doc); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
