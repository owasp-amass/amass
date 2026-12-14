// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package chart

import (
	"bytes"
	"strings"
	"testing"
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
	c := counts("t", "u", m, func(k string) string { return "#" + k + k + k + k + k + k })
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
