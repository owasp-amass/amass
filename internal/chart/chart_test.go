// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package chart

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

func sample() Chart {
	return Chart{Title: "Services by port — acme.example", Unit: "services",
		Labels: []string{"443", "80", "22"},
		Series: []Series{{Values: []float64{12, 7, 2}, Colors: []string{"bad", "", "green"}}}}
}

// Every format comes out as that kind of file, in every scheme.
func TestWrite(t *testing.T) {
	for _, name := range Schemes {
		s, err := SchemeNamed(name)
		if err != nil {
			t.Fatal(err)
		}
		for format, head := range map[string]string{FormatPNG: "\x89PNG", FormatSVG: "<svg", FormatPDF: "%PDF"} {
			var b bytes.Buffer
			if err := Write(&b, sample(), s, format); err != nil {
				t.Fatalf("%s %s: %v", name, format, err)
			}
			got := b.String()
			if format == FormatSVG {
				got = got[strings.Index(got, "<svg"):]
			}
			if !strings.HasPrefix(got, head) {
				t.Errorf("%s %s does not start as one: %q", name, format, got[:min(len(got), 12)])
			}
		}
	}

	// two series, side by side, with a legend
	two := sample()
	two.Series = append(two.Series, Series{Name: "not seen since", Values: []float64{1, 0, 3}, Color: "muted"})
	two.Series[0].Name = "first stored"
	var b bytes.Buffer
	if err := Write(&b, two, schemes["light"], FormatSVG); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "not seen since") {
		t.Error("the legend does not name the second series")
	}
}

func TestWriteRefuses(t *testing.T) {
	s, _ := SchemeNamed("")
	if s.Name != "dark" {
		t.Errorf("the default scheme is %q, want the control room (dark)", s.Name)
	}
	if _, err := SchemeNamed("neon"); err == nil {
		t.Error("an unknown scheme was taken")
	}
	many := Chart{Series: []Series{{}}}
	for range maxRows + 1 {
		many.Labels = append(many.Labels, "x")
		many.Series[0].Values = append(many.Series[0].Values, 1)
	}
	short := sample()
	short.Series[0].Values = short.Series[0].Values[:1]
	for name, c := range map[string]Chart{"empty": {}, "too many rows": many, "short series": short} {
		if err := Write(&bytes.Buffer{}, c, s, FormatPNG); err == nil {
			t.Errorf("%s was drawn", name)
		}
	}
	if err := Write(&bytes.Buffer{}, sample(), s, "gif"); err == nil {
		t.Error("an unknown format was written")
	}
}

// A chart of counts shows the largest first, at most top of them, and says
// when it leaves some out.
func TestCounts(t *testing.T) {
	m := map[string]int{"zero": 0}
	for i := range top + 3 {
		m[string(rune('a'+i))] = i + 1
	}
	c := counts("t", "u", m, func(k string) string { return "#" + k + k + k + k + k + k }, nil)
	if len(c.Labels) != top || c.Labels[0] != string(rune('a'+top+2)) || c.Series[0].Values[0] != top+3 {
		t.Errorf("rows %v %v", c.Labels, c.Series[0].Values)
	}
	if c.Subtitle != "the 15 largest of 18" || len(c.Series[0].Colors) != top {
		t.Errorf("subtitle %q, %d colours", c.Subtitle, len(c.Series[0].Colors))
	}
	if got := cut(c, true, "the limit was reached").Subtitle; !strings.HasSuffix(got, " · partial: the limit was reached") {
		t.Errorf("a cut chart says %q", got)
	}
}

func TestKinds(t *testing.T) {
	for _, name := range KindNames() {
		k, err := KindNamed(name)
		if err != nil || k.Description == "" || k.build == nil {
			t.Errorf("%s: %+v %v", name, k, err)
		}
	}
	if _, err := KindNamed("pie"); err == nil || !strings.Contains(err.Error(), "ports") {
		t.Errorf("an unknown chart: %v", err)
	}
	if got := (Scheme{Accent: schemes["dark"].Accent}).colorOf("green"); got == schemes["dark"].Accent {
		t.Error("a CSS colour name is not read")
	}
}

// The hosts grid puts the hosts with the most ports first and the ports in
// order, and marks a port unusual for its service.
func TestPortGrid(t *testing.T) {
	r := lens.ServicesReport{Services: []lens.ExposedService{
		{Service: graph.Asset{ID: "s1"}, Endpoints: []string{"www.acme.example:443", "www.acme.example:8443",
			"api.acme.example:443"}, UnusualPorts: []string{"8443/tcp"}},
		{Service: graph.Asset{ID: "s2"}, Endpoints: []string{"2001:db8::1:22", "www.acme.example:22"}},
	}}
	c := portGrid(r, graph.Asset{Type: "FQDN", Key: "acme.example"})
	m := c.Matrix
	if m == nil || strings.Join(m.Rows, ",") != "www.acme.example,2001:db8::1,api.acme.example" ||
		strings.Join(m.Columns, ",") != "22,443,8443" {
		t.Fatalf("grid %+v", m)
	}
	if len(m.Cells) != 5 || m.Cells[2] != [3]int{2, 0, portUnusual} || m.Cells[1] != [3]int{1, 0, portExpected} {
		t.Errorf("cells %v", m.Cells)
	}
	// each row and each cell names the services behind it
	if len(m.CellMembers) != len(m.Cells) || strings.Join(m.CellMembers[0], ",") != "s2" ||
		strings.Join(m.CellMembers[1], ",") != "s1" {
		t.Errorf("cell members %v", m.CellMembers)
	}
	if len(m.RowMembers) != 3 || strings.Join(m.RowMembers[0], ",") != "s1,s2" ||
		strings.Join(m.RowMembers[1], ",") != "s2" {
		t.Errorf("row members %v", m.RowMembers)
	}
}

// Each bar names the stored assets it counts, each once and at most
// MaxMembers of them, and a chart with none names none.
func TestMembers(t *testing.T) {
	members := memberSet{}
	for i := range MaxMembers + 5 {
		members.add("a", fmt.Sprintf("id%d", i))
	}
	members.add("b", "x")
	members.add("b", "x")
	members.add("b", "")
	c := counts("t", "u", map[string]int{"a": 9, "b": 1, "c": 1}, nil, members)
	got := c.Series[0].Members
	if len(got) != 3 || len(got[0]) != MaxMembers || strings.Join(got[1], ",") != "x" || got[2] == nil ||
		len(got[2]) != 0 {
		t.Errorf("members %d %v %v", len(got[0]), got[1], got[2])
	}
	if c := counts("t", "u", map[string]int{"a": 1}, nil, nil); c.Series[0].Members != nil {
		t.Errorf("members with none named: %v", c.Series[0].Members)
	}
	g := groupMembers([]lens.ChangeGroup{{Key: "Let's Encrypt", Count: 2, IDs: []string{"c1", "c2"}}})
	if strings.Join(g["Let's Encrypt"], ",") != "c1,c2" {
		t.Errorf("group members %v", g)
	}
}

// Certificates are listed by when they expire, the soonest first.
func TestExpiryDates(t *testing.T) {
	late := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	soon := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	c := expiryDates([]lens.CertificateExpiry{{Subject: "www.acme.example", Issuer: "Example CA", NotAfter: late},
		{ID: "42", Issuer: "Example CA", NotAfter: soon}}, graph.Asset{Type: "FQDN", Key: "acme.example"})
	if len(c.Dates) != 2 || c.Dates[0].Date != "2026-12-20" || c.Dates[0].Label != "42" ||
		c.Dates[1].Label != "www.acme.example" || c.WarnDays <= 0 {
		t.Errorf("dates %+v", c)
	}
	for _, k := range KindNames() {
		if k == "hosts" || k == "expiry" {
			t.Errorf("%s is drawn only in the explorer, and is offered as a picture", k)
		}
	}
}
