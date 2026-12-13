// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package nmap

import (
	"bytes"
	"encoding/xml"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export/targets"
)

var (
	at   = time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	seen = time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
)

func addrs(values ...string) []netip.Addr {
	out := make([]netip.Addr, len(values))
	for i, v := range values {
		out[i] = netip.MustParseAddr(v)
	}
	return out
}

func input() Input {
	return Input{Args: "amass export nmap -d owasp.org", Version: "v5.0.0", At: at,
		Endpoints: []targets.Endpoint{
			{Host: "www.owasp.org", Port: 443, ID: "web", LastSeen: seen, Addresses: addrs("203.0.113.9", "203.0.113.10")},
			{Host: "owasp.org", Port: 443, ID: "web", LastSeen: seen.AddDate(0, 0, -2), Addresses: addrs("203.0.113.9")},
			{Host: "www.owasp.org", Port: 22, ID: "ssh", LastSeen: seen, Addresses: addrs("203.0.113.9", "203.0.113.10")},
			{Host: "portal.owasp.org", Port: 8443, ID: "odd", LastSeen: seen, Addresses: addrs("2001:db8::1")},
			{Host: "lost.owasp.org", Port: 80, ID: "web", LastSeen: seen},
			{Host: "192.0.2.9", Port: 3389, ID: "rdp", LastSeen: seen, Addresses: addrs("192.0.2.9")},
			{Host: "203.0.113.9", Port: 443, ID: "direct", LastSeen: seen, Addresses: addrs("203.0.113.9")},
		},
		Details: map[string]Detail{
			"web":    {Type: "web-service", Product: "nginx", Version: "1.18.0", TLS: true},
			"direct": {Type: "web-service", Product: "Apache <httpd> & \"more\""},
			"ssh":    {Type: "ssh", Product: "OpenSSH", Version: "8.9"},
			"odd":    {Type: "a kind Nmap has no name for"},
		}}
}

// A file lists each address once, with the names seen pointing at it and
// its ports in order: a service seen through a name under each address
// the name points at, and one with no address counted and left out.
func TestBuild(t *testing.T) {
	r := Build(input())
	if r.Hosts != 4 || r.Ports != 6 || r.Unplaced != 1 {
		t.Errorf("hosts %d, ports %d, unplaced %d", r.Hosts, r.Ports, r.Unplaced)
	}
	var written bytes.Buffer
	if err := r.Write(&written); err != nil {
		t.Fatal(err)
	}
	text := written.String()
	if !strings.HasPrefix(text, xml.Header+"<!DOCTYPE nmaprun>\n<!-- Written by OWASP Amass (amass export nmap), not by Nmap.") ||
		!strings.Contains(text, `<nmaprun scanner="nmap" args="amass export nmap -d owasp.org" start="1797098400"`) ||
		!strings.Contains(text, `version="amass v5.0.0" xmloutputversion="1.05"`) || strings.Contains(text, "lost.owasp.org") {
		t.Errorf("the file:\n%s", text)
	}

	var doc run
	if err := xml.Unmarshal(written.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, h := range doc.Hosts {
		order = append(order, h.Address.Addr+"/"+h.Address.Type)
		if h.Status.State != "up" || h.Status.Reason != "user-set" || len(h.Ports) == 0 {
			t.Errorf("host %+v", h)
		}
		for _, p := range h.Ports {
			if p.Protocol != "tcp" || p.State.State != "open" || p.State.Reason != "amass" {
				t.Errorf("port %+v of %s", p, h.Address.Addr)
			}
		}
	}
	if strings.Join(order, " ") != "192.0.2.9/ipv4 203.0.113.9/ipv4 203.0.113.10/ipv4 2001:db8::1/ipv6" {
		t.Errorf("hosts in order: %v", order)
	}

	first := doc.Hosts[1]
	if len(first.Hostnames) != 2 || first.Hostnames[0].Name != "owasp.org" || first.Hostnames[1].Name != "www.owasp.org" ||
		first.Hostnames[0].Type != "user" || first.Start != seen.Unix() || first.End != seen.Unix() {
		t.Errorf("names and times of %s: %+v", first.Address.Addr, first)
	}
	if len(first.Ports) != 2 || first.Ports[0].ID != 22 || first.Ports[1].ID != 443 {
		t.Fatalf("ports of %s: %+v", first.Address.Addr, first.Ports)
	}
	// what was seen on the address itself is kept over what a name showed
	if ssh, web := first.Ports[0].Service, first.Ports[1].Service; ssh == nil || ssh.Name != "ssh" ||
		ssh.Product != "OpenSSH" || ssh.Version != "8.9" || ssh.Tunnel != "" || ssh.Method != "probed" || ssh.Conf != 10 ||
		web == nil || web.Name != "http" || web.Product != `Apache <httpd> & "more"` || web.Tunnel != "" {
		t.Errorf("services of %s: %+v %+v", first.Address.Addr, ssh, web)
	}
	second := doc.Hosts[2]
	if web := second.Ports[1].Service; len(second.Hostnames) != 1 || web == nil || web.Product != "nginx" ||
		web.Version != "1.18.0" || web.Tunnel != "ssl" {
		t.Errorf("the second address of a name: %+v", second)
	}
	// a kind of service Nmap has no name for, and one nothing is known of
	if doc.Hosts[3].Ports[0].Service != nil || doc.Hosts[0].Ports[0].Service != nil || doc.Hosts[0].Hostnames != nil {
		t.Errorf("services with no name: %+v %+v", doc.Hosts[3], doc.Hosts[0])
	}
	if doc.Stats.Hosts.Up != 4 || doc.Stats.Hosts.Total != 4 || doc.Stats.Finished.Exit != "success" ||
		!strings.Contains(doc.Stats.Finished.Summary, "4 hosts and 6 open ports") ||
		!strings.Contains(doc.Stats.Finished.Summary, "nothing was scanned") {
		t.Errorf("the run's statistics: %+v", doc.Stats)
	}

	// no services: a file of no hosts, which is still a file
	written.Reset()
	if r = Build(Input{At: at}); r.Hosts != 0 || r.Write(&written) != nil ||
		!strings.Contains(written.String(), `<hosts up="0" down="0" total="0">`) {
		t.Errorf("a file of nothing: %+v\n%s", r, written.String())
	}
}

// TestSample writes the sample file where AMASS_NMAP_SAMPLE says, to be
// checked against Nmap's DTD and read by the tools that import the
// format: xmllint --noout --dtdvalid nmap.dtd <file>.
func TestSample(t *testing.T) {
	path := os.Getenv("AMASS_NMAP_SAMPLE")
	if path == "" {
		t.Skip("no sample asked for")
	}
	var written bytes.Buffer
	if err := Build(input()).Write(&written); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, written.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
