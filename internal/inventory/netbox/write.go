// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package netbox

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Options say how objects are written.
type Options struct {
	// Tag marks what Amass creates through the API; it is made when
	// NetBox has none of the name. Import files name it only when
	// TagInFiles is set, since an import fails on a tag NetBox lacks.
	Tag        string
	TagInFiles bool
	// RIR names the registry autonomous systems are created under, as
	// NetBox names it: NetBox takes no autonomous system without one, so
	// they are left out when it is empty.
	RIR string
	// Description is written on what is created.
	Description string
}

// DefaultTag and DefaultDescription mark what Amass creates.
const (
	DefaultTag         = "amass"
	DefaultDescription = "Found by OWASP Amass"
	statusActive       = "active"
)

// The files NetBox's import reads, one for each kind of object.
const (
	FileAddresses = "netbox-ip-addresses.csv"
	FilePrefixes  = "netbox-prefixes.csv"
	FileASNs      = "netbox-asns.csv"
)

// WriteFiles writes a plan as the CSV files NetBox's import reads, one for
// each kind of object that the plan has any of, in a directory it makes,
// and returns their paths. Only their owner can read them.
func WriteFiles(dir string, p Plan, opt Options) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tagged := func(header, row []string) ([]string, []string) {
		if opt.TagInFiles && opt.Tag != "" {
			return append(header, "tags"), append(row, opt.Tag)
		}
		return header, row
	}
	var written []string
	write := func(name string, header []string, rows [][]string) error {
		if len(rows) == 0 {
			return nil
		}
		path := filepath.Join(dir, name)
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		w := csv.NewWriter(file)
		header, _ = tagged(header, nil)
		_ = w.Write(header)
		for _, row := range rows {
			_, row = tagged(nil, row)
			_ = w.Write(row)
		}
		w.Flush()
		if err := w.Error(); err != nil {
			_ = file.Close()
			return err
		}
		written = append(written, path)
		return file.Close()
	}

	var rows [][]string
	for _, a := range p.Addresses {
		rows = append(rows, []string{a.Address, statusActive, a.DNSName, opt.Description})
	}
	if err := write(FileAddresses, []string{"address", "status", "dns_name", "description"}, rows); err != nil {
		return written, err
	}
	rows = nil
	for _, prefix := range p.Prefixes {
		rows = append(rows, []string{prefix, statusActive, opt.Description})
	}
	if err := write(FilePrefixes, []string{"prefix", "status", "description"}, rows); err != nil {
		return written, err
	}
	rows = nil
	if opt.RIR != "" {
		for _, asn := range p.ASNs {
			rows = append(rows, []string{asn, opt.RIR, opt.Description})
		}
	}
	if err := write(FileASNs, []string{"asn", "rir", "description"}, rows); err != nil {
		return written, err
	}
	return written, nil
}

// Result counts what was put into NetBox.
type Result struct {
	Addresses, Prefixes, ASNs, Fills int
	// TagCreated is whether the tag had to be made.
	TagCreated bool
}

// Apply puts a plan into NetBox: it makes the tag when NetBox has none,
// creates the plan's addresses, networks and autonomous systems, and sets
// the DNS names of the plan's fills. The plan should be one made against
// what NetBox holds (Plan.Missing), so that nothing is created twice. It
// stops at the first refusal and reports what it did before it.
func (c *Client) Apply(ctx context.Context, p Plan, opt Options) (Result, error) {
	var res Result
	var tags []int
	if opt.Tag != "" && len(p.Addresses)+len(p.Prefixes)+len(p.ASNs) > 0 {
		tag, created, err := c.tag(ctx, opt.Tag)
		if err != nil {
			return res, err
		}
		tags, res.TagCreated = []int{tag}, created
	}
	object := func(fields map[string]any) map[string]any {
		fields["description"] = opt.Description
		if tags != nil {
			fields["tags"] = tags
		}
		return fields
	}

	var objects []map[string]any
	for _, a := range p.Addresses {
		objects = append(objects, object(map[string]any{"address": a.Address, "status": statusActive,
			"dns_name": a.DNSName}))
	}
	n, err := c.send(ctx, http.MethodPost, pathAddresses, objects)
	res.Addresses = n
	if err != nil {
		return res, err
	}

	objects = nil
	for _, prefix := range p.Prefixes {
		objects = append(objects, object(map[string]any{"prefix": prefix, "status": statusActive}))
	}
	n, err = c.send(ctx, http.MethodPost, pathPrefixes, objects)
	res.Prefixes = n
	if err != nil {
		return res, err
	}

	objects = nil
	if opt.RIR != "" {
		for _, asn := range p.ASNs {
			number, err := strconv.ParseInt(asn, 10, 64)
			if err != nil {
				continue
			}
			objects = append(objects, object(map[string]any{"asn": number, "rir": map[string]any{"name": opt.RIR}}))
		}
	}
	n, err = c.send(ctx, http.MethodPost, pathASNs, objects)
	res.ASNs = n
	if err != nil {
		return res, err
	}

	objects = nil
	for _, f := range p.Fills {
		objects = append(objects, map[string]any{"id": f.ID, "dns_name": f.DNSName})
	}
	n, err = c.send(ctx, http.MethodPatch, pathAddresses, objects)
	res.Fills = n
	return res, err
}

// send creates (POST) or changes (PATCH) objects, a batch a request, and
// reports how many NetBox took.
func (c *Client) send(ctx context.Context, method, path string, objects []map[string]any) (int, error) {
	done := 0
	for start := 0; start < len(objects); start += batchSize {
		batch := objects[start:min(start+batchSize, len(objects))]
		if _, err := c.do(ctx, method, path, batch); err != nil {
			return done, fmt.Errorf("after %d of %d: %w", done, len(objects), err)
		}
		done += len(batch)
	}
	return done, nil
}

// tag finds the tag by its slug, or makes it, and returns its ID.
func (c *Client) tag(ctx context.Context, name string) (int, bool, error) {
	slug := strings.Trim(strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, strings.ToLower(strings.TrimSpace(name))), "-")
	if slug == "" {
		return 0, false, errors.New("the netbox tag has no letters or digits")
	}
	found, err := c.list(ctx, pathTags, url.Values{"slug": {slug}})
	if err != nil {
		return 0, false, err
	}
	if len(found) > 0 {
		return id(found[0]), false, nil
	}
	answer, err := c.do(ctx, http.MethodPost, pathTags, map[string]any{"name": name, "slug": slug,
		"description": "Created by OWASP Amass for what it adds"})
	if err != nil {
		return 0, false, err
	}
	var made map[string]any
	if err := decodeNumbers(answer, &made); err != nil || id(made) == 0 {
		return 0, false, errors.New("netbox made the tag and did not say which it is")
	}
	return id(made), true, nil
}
