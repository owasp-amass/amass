// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package scans reads the results of a vulnerability scan (Nuclei's JSON
// Lines, a Greenbone or OpenVAS XML report, or a Nessus file) as an
// inventory of what the scan reached: the names, the addresses and the
// services it found something on or looked at. Compared with what Amass
// holds, that says what the scan never covered and what it reached that
// Amass does not know. It reads what was reached, not what was found
// there: no finding is kept.
package scans

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// The scanners whose results are read, as Read names them.
const (
	Nuclei    = "Nuclei"
	Greenbone = "Greenbone"
	Nessus    = "Nessus"
)

// maxScan is the most of a file that is read.
const maxScan = 512 << 20

// target is one thing a scan reached: a host by name, by address, or
// both, and a port on it when one is known.
type target struct {
	name, address, proto, port string
}

// Read reads a scan's results, telling the scanner from how the file
// begins, and returns what it reached as an inventory and the scanner's
// name.
func Read(r io.Reader) (inventory.File, string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxScan+1))
	if err != nil {
		return inventory.File{}, "", err
	}
	if len(data) > maxScan {
		return inventory.File{}, "", fmt.Errorf("the scan is larger than %d MB", maxScan>>20)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	head := bytes.TrimSpace(data)
	var targets []target
	var scanner string
	switch {
	case len(head) == 0:
		return inventory.File{}, "", errors.New("the scan is empty")
	case head[0] == '{' || head[0] == '[':
		scanner = Nuclei
		targets, err = readNuclei(data)
	case head[0] == '<':
		scanner, targets, err = readXML(data)
	default:
		return inventory.File{}, "", errors.New("the scan is not Nuclei's JSON Lines, a Greenbone or OpenVAS " +
			"report, or a Nessus file")
	}
	if err != nil {
		return inventory.File{}, scanner, err
	}
	f, err := asInventory(targets)
	return f, scanner, err
}

// asInventory writes the targets as inventory rows: a name with the
// address it was reached at, and a service on the address, or on the
// name when no address is known.
func asInventory(targets []target) (inventory.File, error) {
	rows := make([]map[string]string, 0, len(targets))
	seen := map[string]bool{}
	for _, t := range targets {
		row := map[string]string{}
		if t.name != "" {
			row["name"] = t.name
		}
		if t.address != "" {
			row["address"] = t.address
		}
		host := t.address
		if host == "" {
			host = t.name
		}
		if host != "" && t.port != "" && t.port != "0" {
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			row["service"] = host + ":" + t.proto + ":" + t.port
		}
		if len(row) == 0 {
			continue
		}
		key := row["name"] + "|" + row["address"] + "|" + row["service"]
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return inventory.File{}, errors.New("the scan reached no host")
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return inventory.File{}, err
	}
	return inventory.Read(bytes.NewReader(data), inventory.FormatJSON, nil)
}

// hostTarget tells a host written as a name, an address, a host:port or a
// URL apart.
func hostTarget(host string) target {
	host = strings.TrimSpace(host)
	var t target
	if u, err := url.Parse(host); err == nil && u.Scheme != "" && u.Host != "" {
		host = u.Host
		switch u.Scheme {
		case "https":
			t.port = "443"
		case "http":
			t.port = "80"
		}
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		host, t.port = h, p
	}
	host = strings.Trim(host, "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		t.address = a.Unmap().String()
	} else {
		t.name = strings.ToLower(strings.TrimSuffix(host, "."))
	}
	t.proto = "tcp"
	return t
}

// readNuclei reads Nuclei's JSON Lines (-jsonl), or a JSON array of the
// same results (-json-export): each result's host, the address it was
// reached at, and its port.
func readNuclei(data []byte) ([]target, error) {
	type result struct {
		Host      string `json:"host"`
		IP        string `json:"ip"`
		Port      string `json:"port"`
		MatchedAt string `json:"matched-at"`
		Template  string `json:"template-id"`
	}
	var results []result
	if t := bytes.TrimSpace(data); t[0] == '[' {
		if err := json.Unmarshal(t, &results); err != nil {
			return nil, fmt.Errorf("the Nuclei results: %w", err)
		}
	} else {
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
		for n := 1; sc.Scan(); n++ {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var r result
			if err := json.Unmarshal(line, &r); err != nil {
				return nil, fmt.Errorf("line %d of the Nuclei results: %w", n, err)
			}
			results = append(results, r)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	var out []target
	for _, r := range results {
		if r.Template == "" && r.Host == "" {
			return nil, errors.New("the JSON is not Nuclei's results: a result has neither template-id nor host")
		}
		t := hostTarget(r.Host)
		if r.MatchedAt != "" {
			if m := hostTarget(r.MatchedAt); m.port != "" && (m.name == t.name || m.address == t.address) {
				t.port = m.port
			}
		}
		if r.Port != "" {
			t.port = r.Port
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(r.IP)); err == nil {
			t.address = a.Unmap().String()
		}
		out = append(out, t)
	}
	return out, nil
}

// readXML reads a Nessus file or a Greenbone report, by its root element.
func readXML(data []byte) (string, []target, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", nil, errors.New("the XML is neither a Nessus file nor a Greenbone or OpenVAS report")
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "NessusClientData_v2":
			targets, err := readNessus(data)
			return Nessus, targets, err
		case "report", "get_reports_response":
			targets, err := readGreenbone(data)
			return Greenbone, targets, err
		}
		return "", nil, fmt.Errorf("the XML's root is <%s>, not a Nessus file's or a Greenbone report's",
			start.Name.Local)
	}
}

// readNessus reads each host of a Nessus file: its address and name, and
// each port a result was reported on.
func readNessus(data []byte) ([]target, error) {
	var doc struct {
		Hosts []struct {
			Name       string `xml:"name,attr"`
			Properties []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:",chardata"`
			} `xml:"HostProperties>tag"`
			Items []struct {
				Port  string `xml:"port,attr"`
				Proto string `xml:"protocol,attr"`
			} `xml:"ReportItem"`
		} `xml:"Report>ReportHost"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("the Nessus file: %w", err)
	}
	var out []target
	for _, h := range doc.Hosts {
		base := hostTarget(h.Name)
		for _, p := range h.Properties {
			switch p.Name {
			case "host-ip":
				if a, err := netip.ParseAddr(strings.TrimSpace(p.Value)); err == nil {
					base.address = a.Unmap().String()
				}
			case "host-fqdn", "hostname":
				if base.name == "" {
					if n := hostTarget(p.Value); n.name != "" {
						base.name = n.name
					}
				}
			}
		}
		base.port = ""
		out = append(out, base)
		for _, it := range h.Items {
			t := base
			t.port, t.proto = it.Port, strings.ToLower(it.Proto)
			out = append(out, t)
		}
	}
	return out, nil
}

// readGreenbone reads each result of a Greenbone or OpenVAS report: the
// host's address and name, and the port, written as 443/tcp
// (general/tcp is the host as a whole).
func readGreenbone(data []byte) ([]target, error) {
	type result struct {
		Host struct {
			Address  string `xml:",chardata"`
			Hostname string `xml:"hostname"`
		} `xml:"host"`
		Port string `xml:"port"`
	}
	var doc struct {
		// a report written alone, one inside its report element, and one
		// as GMP's get_reports answers
		Results []result `xml:"results>result"`
		Inner   []result `xml:"report>results>result"`
		Deep    []result `xml:"report>report>results>result"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("the Greenbone report: %w", err)
	}
	var out []target
	for _, r := range append(append(doc.Results, doc.Inner...), doc.Deep...) {
		t := hostTarget(r.Host.Address)
		if n := strings.TrimSpace(r.Host.Hostname); n != "" {
			t.name = strings.ToLower(strings.TrimSuffix(n, "."))
		}
		if port, proto, ok := strings.Cut(strings.TrimSpace(r.Port), "/"); ok {
			if _, err := strconv.Atoi(port); err == nil {
				t.port, t.proto = port, strings.ToLower(proto)
			}
		}
		out = append(out, t)
	}
	return out, nil
}
