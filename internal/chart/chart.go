// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package chart draws the numbers the lenses find as pictures: PNG, SVG or
// PDF files a person keeps or attaches, and the PNG an assistant shows. A
// chart is horizontal bars, one row a label, in one of the explorer's
// colour schemes. The command line (amass export chart) and the MCP chart
// tool both draw with it.
package chart

import (
	"errors"
	"fmt"
	"image/color"
	"io"
	"strings"

	"golang.org/x/image/colornames"
	"gonum.org/v1/plot"
	"gonum.org/v1/plot/font"
	"gonum.org/v1/plot/plotter"
	"gonum.org/v1/plot/text"
	"gonum.org/v1/plot/vg"
	"gonum.org/v1/plot/vg/draw"
	"gonum.org/v1/plot/vg/vgimg"
	"gonum.org/v1/plot/vg/vgpdf"
	"gonum.org/v1/plot/vg/vgsvg"
)

// The formats a chart is written in.
const (
	FormatPNG = "png"
	FormatSVG = "svg"
	FormatPDF = "pdf"
)

// Formats are the formats a chart is written in.
var Formats = []string{FormatPNG, FormatSVG, FormatPDF}

// Chart is what is drawn: rows of bars, top to bottom, one bar a row for
// each series.
type Chart struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	// Unit names what a bar counts, under the axis ("services", "%").
	Unit   string   `json:"unit"`
	Labels []string `json:"labels"`
	Series []Series `json:"series"`
	// Max fixes the axis's end (100 for shares); 0 fits the longest bar.
	Max float64 `json:"max,omitempty"`
	// A chart only the explorer draws holds a grid of counts (Matrix) or
	// dated items (Dates) in place of bars.
	Matrix *Matrix `json:"matrix,omitempty"`
	Dates  []Dated `json:"dates,omitempty"`
	// WarnDays is how near its date a dated item is drawn as a warning.
	WarnDays int `json:"warn_days,omitempty"`
}

// Matrix is a grid: a cell is a column, a row and a value, and Legend
// names what each value means.
type Matrix struct {
	Rows    []string       `json:"rows"`
	Columns []string       `json:"columns"`
	Cells   [][3]int       `json:"cells"`
	Legend  map[int]string `json:"legend"`
	// RowMembers are the stored assets each row stands for, and
	// CellMembers each cell's, in the order of Cells, at most MaxMembers
	// each: the explorer selects them when a row or a cell is clicked.
	RowMembers  [][]string `json:"row_members,omitempty"`
	CellMembers [][]string `json:"cell_members,omitempty"`
}

// Dated is an item with a date, in a group.
type Dated struct {
	Label string `json:"label"`
	Group string `json:"group"`
	Date  string `json:"date"`
	ID    string `json:"id,omitempty"`
}

// Series is one bar a row. A bar's colour is its Colors entry when there is
// one, else Color; a colour is a CSS name or #rrggbb, or a role of the
// scheme (accent, muted, good, warn, bad).
type Series struct {
	Name   string    `json:"name,omitempty"`
	Values []float64 `json:"values"`
	Color  string    `json:"color,omitempty"`
	Colors []string  `json:"colors,omitempty"`
	// Members are, for each bar, the stored assets it counts, at most
	// MaxMembers: the explorer selects them when the bar is clicked. A
	// picture leaves them out.
	Members [][]string `json:"members,omitempty"`
}

// MaxMembers bounds the stored assets one mark of a chart names.
const MaxMembers = 200

// Scheme is a colour scheme, as the explorer names them.
type Scheme struct {
	Name                            string
	Background, Text, Muted, Grid   color.Color
	Accent, Good, Warn, Bad, Subtle color.Color
}

// The schemes: control room (the default), graphite and studio light.
var schemes = map[string]Scheme{
	"dark": {Name: "dark", Background: hex("#0c1424"), Text: hex("#e6f1ff"), Muted: hex("#9fb0c8"),
		Grid: hex("#1c2c47"), Accent: hex("#38bdf8"), Good: hex("#34d399"), Warn: hex("#fbbf24"),
		Bad: hex("#f43f5e"), Subtle: hex("#5b7fa8")},
	"graphite": {Name: "graphite", Background: hex("#16171a"), Text: hex("#f3f4f6"), Muted: hex("#a1a1aa"),
		Grid: hex("#2e3137"), Accent: hex("#f5b84a"), Good: hex("#4ade80"), Warn: hex("#fb923c"),
		Bad: hex("#f43f5e"), Subtle: hex("#7a808a")},
	"light": {Name: "light", Background: hex("#ffffff"), Text: hex("#1e293b"), Muted: hex("#64748b"),
		Grid: hex("#e2e8f0"), Accent: hex("#2563eb"), Good: hex("#059669"), Warn: hex("#d97706"),
		Bad: hex("#dc2626"), Subtle: hex("#94a3b8")},
}

// Schemes are the scheme names, the default first.
var Schemes = []string{"dark", "graphite", "light"}

// SchemeNamed returns a scheme by name; "" is the default.
func SchemeNamed(name string) (Scheme, error) {
	if name == "" {
		name = Schemes[0]
	}
	s, ok := schemes[name]
	if !ok {
		return Scheme{}, fmt.Errorf("scheme %q: use %s", name, strings.Join(Schemes, ", "))
	}
	return s, nil
}

func init() {
	// the charts are set in a plain sans face
	plot.DefaultFont = font.Font{Typeface: "Liberation", Variant: "Sans"}
}

// hex is a #rrggbb colour; anything else is grey.
func hex(s string) color.Color {
	var r, g, b uint8
	if _, err := fmt.Sscanf(s, "#%02x%02x%02x", &r, &g, &b); err != nil {
		return color.RGBA{R: 128, G: 128, B: 128, A: 255}
	}
	return color.RGBA{R: r, G: g, B: b, A: 255}
}

// colorOf is a bar's colour: a role of the scheme, #rrggbb or a CSS name.
func (s Scheme) colorOf(c string) color.Color {
	switch c {
	case "", "accent":
		return s.Accent
	case "muted":
		return s.Subtle
	case "good":
		return s.Good
	case "warn":
		return s.Warn
	case "bad":
		return s.Bad
	}
	if strings.HasPrefix(c, "#") {
		return hex(c)
	}
	if named, ok := colornames.Map[strings.ToLower(c)]; ok {
		return named
	}
	return s.Accent
}

// Sizes of a chart, in points.
const (
	width     = 640
	rowHeight = 24
	frame     = 110
	maxRows   = 40
)

// Write draws c in the scheme and writes it in format.
func Write(w io.Writer, c Chart, s Scheme, format string) error {
	p, rows, err := build(c, s)
	if err != nil {
		return err
	}
	wd := vg.Points(width)
	ht := vg.Points(float64(frame + rows*rowHeight*max(1, len(c.Series))))

	switch format {
	case FormatPNG:
		canvas := vgimg.NewWith(vgimg.UseWH(wd, ht), vgimg.UseDPI(144), vgimg.UseBackgroundColor(s.Background))
		p.Draw(draw.New(canvas))
		_, err = vgimg.PngCanvas{Canvas: canvas}.WriteTo(w)
	case FormatSVG:
		// the fonts travel with the picture, so it looks the same anywhere
		canvas := vgsvg.NewWith(vgsvg.UseWH(wd, ht), vgsvg.EmbedFonts(true))
		p.Draw(draw.New(canvas))
		_, err = canvas.WriteTo(w)
	case FormatPDF:
		canvas := vgpdf.New(wd, ht)
		canvas.EmbedFonts(true)
		p.Draw(draw.New(canvas))
		_, err = canvas.WriteTo(w)
	default:
		return fmt.Errorf("format %q: use %s", format, strings.Join(Formats, ", "))
	}
	return err
}

// build lays the chart out: the rows from the top, the bars of a row side
// by side, each bar's value at its end.
func build(c Chart, s Scheme) (*plot.Plot, int, error) {
	rows := len(c.Labels)
	if rows == 0 || len(c.Series) == 0 {
		return nil, 0, errors.New("there is nothing to draw")
	}
	if rows > maxRows {
		return nil, 0, fmt.Errorf("%d rows are too many to read; keep at most %d", rows, maxRows)
	}
	for _, se := range c.Series {
		if len(se.Values) != rows {
			return nil, 0, fmt.Errorf("series %q has %d values for %d rows", se.Name, len(se.Values), rows)
		}
	}

	p := plot.New()
	p.BackgroundColor = s.Background
	p.Title.Text = c.Title
	if c.Subtitle != "" {
		p.Title.Text += "\n" + c.Subtitle
	}
	p.Title.TextStyle.Color = s.Text
	p.Title.TextStyle.Font.Size = vg.Points(13)
	p.Title.Padding = vg.Points(10)
	for _, ax := range []*plot.Axis{&p.X, &p.Y} {
		ax.Color = s.Grid
		ax.Label.TextStyle.Color = s.Muted
		ax.Tick.Color = s.Grid
		ax.Tick.Label.Color = s.Text
		ax.Tick.Label.Font.Size = vg.Points(9)
	}
	p.X.Label.Text = c.Unit
	p.X.Min = 0
	// room is left at the end of the longest bar for its value
	p.X.Max = c.Max
	if p.X.Max <= 0 {
		for _, se := range c.Series {
			for _, v := range se.Values {
				p.X.Max = max(p.X.Max, v)
			}
		}
		p.X.Max = max(1, p.X.Max*1.15)
	}

	grid := plotter.NewGrid()
	grid.Horizontal.Color = color.Transparent
	grid.Vertical.Color = s.Grid
	grid.Vertical.Dashes = []vg.Length{vg.Points(2), vg.Points(3)}
	p.Add(grid)

	// the first label is the top row
	labels := make([]string, rows)
	for i, l := range c.Labels {
		labels[rows-1-i] = trim(l, 38)
	}
	p.NominalY(labels...)

	n := len(c.Series)
	bar := vg.Points(float64(rowHeight*n) * 0.72 / float64(n))
	var marks plotter.XYLabels
	for k, se := range c.Series {
		for i, v := range se.Values {
			bc, err := plotter.NewBarChart(plotter.Values{v}, bar)
			if err != nil {
				return nil, 0, err
			}
			bc.Horizontal = true
			bc.XMin = float64(rows - 1 - i)
			bc.Offset = vg.Length(float64(k)-float64(n-1)/2) * bar
			bc.LineStyle.Width = 0
			col := se.Color
			if i < len(se.Colors) && se.Colors[i] != "" {
				col = se.Colors[i]
			}
			bc.Color = s.colorOf(col)
			p.Add(bc)
			if i == 0 && se.Name != "" {
				p.Legend.Add(se.Name, bc)
			}
			marks.XYs = append(marks.XYs, plotter.XY{X: v, Y: float64(rows-1-i) +
				(float64(k)-float64(n-1)/2)*float64(bar)/float64(rowHeight*n)})
			marks.Labels = append(marks.Labels, number(v, c.Unit))
		}
	}
	values, err := plotter.NewLabels(marks)
	if err != nil {
		return nil, 0, err
	}
	for i := range values.TextStyle {
		values.TextStyle[i].Color = s.Muted
		values.TextStyle[i].Font.Size = vg.Points(8.5)
		values.TextStyle[i].XAlign = text.XLeft
		values.TextStyle[i].YAlign = text.YCenter
	}
	values.Offset = vg.Point{X: vg.Points(4)}
	p.Add(values)

	p.Legend.Top = true
	p.Legend.TextStyle.Color = s.Text
	p.Legend.TextStyle.Font.Size = vg.Points(9)
	return p, rows, nil
}

// number writes a bar's value: whole numbers plainly, shares with a %.
func number(v float64, unit string) string {
	if unit == "%" {
		return fmt.Sprintf("%.0f%%", v)
	}
	if v == float64(int64(v)) {
		return fmt.Sprintf("%d", int64(v))
	}
	return fmt.Sprintf("%.1f", v)
}

// trim shortens a label to n characters.
func trim(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
