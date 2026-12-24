// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	"github.com/owasp-amass/asset-db/repository"
)

// What the web interface's Exports page does: it makes the files the
// export commands write, and the deliveries options.export.run names, both
// by the commands' own code.

// ExportFile is a file the page makes; see export_files.json.
type ExportFile struct {
	Name    string         `json:"name"`
	Title   string         `json:"title"`
	About   string         `json:"about"`
	Part    string         `json:"part"`
	File    string         `json:"file"`
	Type    string         `json:"type"`
	Options []ExportChoice `json:"options,omitempty"`
}

// ExportChoice is what the user can choose of a file: values and their
// words, the usual one first.
type ExportChoice struct {
	Name    string      `json:"name"`
	Title   string      `json:"title"`
	Choices [][2]string `json:"choices"`
}

// ExportFiles are the files the page makes, in the order it shows them.
var ExportFiles = sync.OnceValue(func() []ExportFile {
	var c struct {
		License string       `json:"_license"`
		About   string       `json:"_about"`
		Files   []ExportFile `json:"files"`
	}
	if err := graph.DecodeStrict(semantics.File("export_files.json"), &c); err != nil {
		panic("export_files.json: " + err.Error())
	}
	return c.Files
})

// surfaceReport is the file that is a lens's report, not an export's.
const surfaceReport = "report"

// WriteExportFile writes one of the page's files about root, with what the
// user chose of it, and to notes what the command says beside it. cfg
// gives the engagement's scope. It returns the file and its name.
func WriteExportFile(ctx context.Context, g graph.Graph, cfg *config.Config, root graph.Asset, name string,
	chosen map[string]string, out, notes io.Writer) (ExportFile, error) {
	files := ExportFiles()
	at := slices.IndexFunc(files, func(f ExportFile) bool { return f.Name == name })
	if at < 0 {
		return ExportFile{}, fmt.Errorf("there is no file %q", name)
	}
	file := files[at]
	value := map[string]string{}
	for _, o := range file.Options {
		v := o.Choices[0][0]
		if given, ok := chosen[o.Name]; ok {
			v = given
		}
		if !slices.ContainsFunc(o.Choices, func(c [2]string) bool { return c[0] == v }) {
			return ExportFile{}, fmt.Errorf("%s: %q is not a choice of %s", file.Title, v, o.Title)
		}
		value[o.Name] = v
	}

	if name == surfaceReport {
		r, err := lens.FindReport(ctx, g, oamrepo.Catalog{}, root, lens.LensLimits{})
		if err != nil {
			return ExportFile{}, err
		}
		if partial, why := r.Partial(); partial {
			_, _ = fmt.Fprintln(notes, "The report is partial: "+why)
		}
		_, err = io.WriteString(out, r.Text())
		return file, err
	}

	d := delivery{format: export.FormatJSONL, out: out, errout: notes}
	if f := value["format"]; f != "" {
		d.format = f
		file.File = strings.ReplaceAll(file.File, "{ext}", f)
		if f == export.FormatJSONL {
			file.Type = "application/x-ndjson"
		}
	}
	req := pageRequest(root)
	req.operation = "export-" + name
	req.include, req.tlp, req.since, req.minSeverity, req.own = value["include"], value["tlp"], value["since"],
		value["min_severity"], value["held-only"] != ""
	if err := connectExport(&req, &d, cfg, nil, os.LookupEnv, nil); err != nil {
		return ExportFile{}, err
	}
	gg, ok := g.(groupGraph)
	if !ok {
		return ExportFile{}, errors.New("the database cannot look up names")
	}
	return file, runExport(ctx, gg, req, d)
}

// pageRequest is an export of an asset already found: the names are for
// what the export says of itself.
func pageRequest(root graph.Asset) exportRequest {
	req := exportRequest{root: &root}
	if root.Type == "FQDN" {
		req.domain = graph.AssetLabel(root)
	} else {
		req.org = graph.AssetLabel(root)
	}
	return req
}

// Deliveries says what amass export run would deliver with a
// configuration, such as "findings to splunk"; none when it names none.
func Deliveries(cfg *config.Config) ([]string, error) {
	plan, err := cfg.ExportRun()
	if err != nil || len(plan) == 0 {
		return nil, err
	}
	steps, err := runSteps(cfg)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.String())
	}
	return out, nil
}

// Deliver does what amass export run does for root, and writes what
// became of each delivery to out. Without apply it sends nothing and says
// what it would send.
func Deliver(ctx context.Context, g graph.Graph, cfg *config.Config, repo repository.Repository, j *review.Journal,
	root graph.Asset, apply bool, out io.Writer) error {
	gg, ok := g.(groupGraph)
	if !ok {
		return errors.New("the database cannot look up names")
	}
	// what was sent before is remembered where the command keeps it
	_, journal, err := cfg.AIAttribution(os.LookupEnv)
	if err != nil {
		return err
	}
	base := pageRequest(root)
	base.memory, base.apply, base.journal = alertMemoryPath(journal), apply, j
	r := &exportRunner{cfg: cfg, repo: repo, lookup: os.LookupEnv, environ: os.Environ(), out: out, errout: out,
		base: base, onPage: true, run: func(ctx context.Context, req exportRequest, d delivery) error {
			return runExport(ctx, gg, req, d)
		}}
	return r.runAll(ctx)
}

// subject is what an export is about: the asset the request holds, or the
// domain or organization it names.
func (req exportRequest) subject(ctx context.Context, g groupGraph) (graph.Asset, error) {
	if req.root != nil {
		return *req.root, nil
	}
	return groupRoot(ctx, g, req.domain, req.org)
}
