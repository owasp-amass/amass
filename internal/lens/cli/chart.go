// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/chart"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// chartOptions are the flags of amass export chart besides -o.
type chartOptions struct {
	kind, scheme string
}

// chartFlags adds the flags of amass export chart.
func chartFlags(fs *flag.FlagSet, o *chartOptions) {
	fs.StringVar(&o.kind, "kind", "", "chart: what is drawn: "+strings.Join(chart.KindNames(), ", "))
	fs.StringVar(&o.scheme, "scheme", "", "chart: the colour scheme, as the explorer's: "+
		strings.Join(chart.Schemes, ", ")+" (default dark, the control room)")
}

// drawChart writes the chart of a domain (-d) or an organization (-org) to
// file, or as a PNG to out without one. It reads only.
func drawChart(ctx context.Context, g groupGraph, domain, org string, limits lens.LensLimits, o chartOptions,
	file string, out io.Writer) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	kind, err := chart.KindNamed(o.kind)
	if err != nil {
		return err
	}
	if kind.ExplorerOnly {
		return fmt.Errorf("the %s chart is drawn only in the explorer (amass viz opens it); use %s", kind.Name,
			strings.Join(chart.KindNames(), ", "))
	}
	scheme, err := chart.SchemeNamed(o.scheme)
	if err != nil {
		return err
	}
	format, err := chartFormat(file)
	if err != nil {
		return err
	}
	root, err := groupRoot(ctx, g, domain, org)
	if err != nil {
		return err
	}
	gr, ok := g.(graph.Graph)
	if !ok {
		return errors.New("the chart needs the Asset Database's graph")
	}
	c, err := kind.Build(ctx, gr, oamrepo.Catalog{}, root, limits)
	if err != nil {
		return err
	}

	if file == "" || file == "-" {
		// a picture is written as it is, not as text cleaned of control
		// characters
		if pw, ok := out.(*plainWriter); ok {
			out = pw.w
		}
		return chart.Write(out, c, scheme, format)
	}
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	if err := chart.Write(f, c, scheme, format); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "wrote %s: %s\n", file, c.Title)
	return err
}

// chartFormat is the format a chart file's name asks for: a PNG on standard
// output without one.
func chartFormat(file string) (string, error) {
	if file == "" || file == "-" {
		return chart.FormatPNG, nil
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(file)), ".")
	for _, f := range chart.Formats {
		if ext == f {
			return f, nil
		}
	}
	return "", fmt.Errorf("-o %s: a chart's file name ends in .png, .svg or .pdf", file)
}
