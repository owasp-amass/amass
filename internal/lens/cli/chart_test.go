// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/lens"
)

func TestChartFormat(t *testing.T) {
	for file, want := range map[string]string{"": "png", "-": "png", "ports.png": "png", "Ports.SVG": "svg",
		"out/report.pdf": "pdf"} {
		if got, err := chartFormat(file); err != nil || got != want {
			t.Errorf("%s: %q %v, want %s", file, got, err, want)
		}
	}
	for _, file := range []string{"ports.gif", "ports"} {
		if _, err := chartFormat(file); err == nil {
			t.Errorf("%q was taken", file)
		}
	}
}

// What a chart is asked for is checked before the database is read.
func TestDrawChartRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		o    chartOptions
		file string
		want string
	}{
		"no kind":       {chartOptions{}, "a.png", "ports"},
		"bad kind":      {chartOptions{kind: "pie"}, "a.png", "ports"},
		"bad scheme":    {chartOptions{kind: "ports", scheme: "neon"}, "a.png", "graphite"},
		"bad file ext":  {chartOptions{kind: "ports"}, "a.gif", ".png"},
		"explorer only": {chartOptions{kind: "expiry"}, "a.png", "only in the explorer"},
	} {
		err := drawChart(context.Background(), nil, "acme.example", "", lens.LensLimits{}, tc.o, tc.file,
			&bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want it to name %q", name, err, tc.want)
		}
	}
}
