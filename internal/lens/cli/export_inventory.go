// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/inventory/scans"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// exportInventory delivers what root holds as an asset inventory lists
// assets, one record for each. It reads only, and says when the lens
// stopped early, since an inventory that is partial looks like one that is
// whole.
func exportInventory(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits, d delivery) error {
	r, err := lens.FindInventory(ctx, g, schema, root, limits)
	if err != nil {
		return err
	}
	if r.Truncated {
		_, _ = fmt.Fprintf(d.errout, "The inventory is partial: the lens stopped early (%s)\n", r.Reason)
	}
	return d.deliver(ctx, export.AssetColumns(), export.Records(r.ExportAssets(time.Now())), "assets")
}

// exportReconcile compares the inventory file with what root holds and
// delivers the differences as records; what it counted goes to the error
// stream, so that the records stay what a program reads. It reads the file
// and the database, and changes neither: nothing in a file is added to a
// scope.
func exportReconcile(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, since time.Time, d delivery) error {
	columns, err := inventory.ParseColumns(req.columns)
	if err != nil {
		return err
	}
	opt := inventory.Options{Since: since}
	for _, status := range strings.Split(req.retired, ",") {
		if status = strings.ToLower(strings.TrimSpace(status)); status != "" {
			opt.Retired = append(opt.Retired, status)
		}
	}

	source := req.inventory
	var inv inventory.File
	if req.from != "" {
		from := req.source
		if from == nil && req.system != nil {
			from = req.system
		}
		if from == nil {
			return fmt.Errorf("%s is not set up", req.from)
		}
		source = from.label()
		if inv, err = from.read(ctx); err != nil {
			return err
		}
		if n, ok := from.(sourceNotes); ok {
			for _, note := range n.notes() {
				_, _ = fmt.Fprintln(d.errout, note)
			}
		}
	} else if req.scan != "" {
		if inv, source, err = readScanFile(req.scan); err != nil {
			return err
		}
	} else if inv, err = readInventoryFile(req.inventory, columns); err != nil {
		return err
	}

	r, err := lens.FindInventory(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	differences, sum := inventory.Reconcile(inv, r.Held, opt)
	writeReconcileSummary(d.errout, source, graph.AssetLabel(root), since, inv, sum)
	if req.source != nil {
		// an account's addresses: the names that point at one of its
		// provider's addresses it does not hold
		differences = append(differences, reconcileDangling(ctx, req.source, inv, r.Held, opt, d.errout)...)
	}
	at := time.Now().UTC().Format(time.RFC3339)
	for i := range differences {
		differences[i].Time, differences[i].Subject = at, graph.AssetLabel(root)
		differences[i].SubjectType = root.Type
	}

	if r.Truncated {
		_, _ = fmt.Fprintf(d.errout, "What Amass holds was read in part: the lens stopped early (%s), so some of "+
			"what is called not seen may be held\n", r.Reason)
	}
	return d.deliver(ctx, export.DifferenceColumns(), export.Records(differences), "differences")
}

// readScanFile reads a scan's results as what the scan reached, and says
// which scanner's they are.
func readScanFile(path string) (inventory.File, string, error) {
	file, err := os.Open(path)
	if err != nil {
		return inventory.File{}, "", err
	}
	defer func() { _ = file.Close() }()
	inv, scanner, err := scans.Read(file)
	if err != nil {
		return inv, "", fmt.Errorf("%s: %w", path, err)
	}
	return inv, "the " + scanner + " scan " + path, nil
}

// readInventoryFile reads an inventory file, in the format its name says
// or, when it says none, the one the file begins as.
func readInventoryFile(path string, columns map[string]string) (inventory.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return inventory.File{}, err
	}
	format := ""
	switch strings.ToLower(filepath.Ext(path)) {
	case ".csv":
		format = inventory.FormatCSV
	case ".json", ".jsonl", ".ndjson":
		format = inventory.FormatJSON
	}
	inv, err := inventory.Read(file, format, columns)
	_ = file.Close()
	if err != nil {
		return inv, fmt.Errorf("%s: %w", path, err)
	}
	return inv, nil
}

// writeReconcileSummary says in a few lines what a comparison read and
// found.
func writeReconcileSummary(w io.Writer, path, subject string, since time.Time, inv inventory.File,
	sum inventory.Summary) {
	window := "everything stored"
	if !since.IsZero() {
		window = "what was seen since " + since.UTC().Format("2006-01-02")
	}
	_, _ = fmt.Fprintf(w, "Compared %s with what Amass holds for %s (%s).\n", path, subject, window)
	_, _ = fmt.Fprintf(w, "  Inventory: %d rows, %d assets; %d rows name no asset; %d assets are outside the subject\n",
		sum.Rows, sum.Listed, sum.Unread, sum.Outside)
	_, _ = fmt.Fprintf(w, "  Amass: %d assets of the kinds compared; %d more not seen in that time are left out\n",
		sum.Held, sum.Stale)
	_, _ = fmt.Fprintf(w, "  Agree: %d   Disagree: %d   Unknown to the inventory: %d   In the inventory, not seen: %d\n",
		sum.Agree, sum.Differences[export.DifferenceDisagree], sum.Differences[export.DifferenceUnknown],
		sum.Differences[export.DifferenceNotSeen])
	_, _ = fmt.Fprintf(w, "  Kinds compared: %s\n", kindList(sum.Compared))
	if len(sum.Skipped) > 0 {
		_, _ = fmt.Fprintf(w, "  Not compared, the inventory lists none: %s\n", kindList(sum.Skipped))
	}
	var read []string
	for role, headers := range inv.Columns {
		read = append(read, role+"="+strings.Join(headers, "+"))
	}
	sort.Strings(read)
	_, _ = fmt.Fprintf(w, "  Columns read: %s\n", strings.Join(read, ", "))
}

func kindList(kinds []inventory.Kind) string {
	if len(kinds) == 0 {
		return "none"
	}
	names := make([]string, len(kinds))
	for i, k := range kinds {
		names[i] = string(k)
	}
	return strings.Join(names, ", ")
}
