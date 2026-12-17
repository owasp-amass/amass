// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
)

// stacRoot is the catalog that names every release and the latest one.
const stacRoot = "https://stac.overturemaps.org/catalog.json"

// maxCatalogBytes bounds one catalog document.
const maxCatalogBytes = 4 << 20

// part is one Parquet file of a collection, with the box its features fall in.
type part struct {
	URL string
	// West, South, East and North bound the file's places, in degrees.
	West, South, East, North float64
}

// covers reports whether the file's box holds the point, give or take pad
// degrees.
func (p part) covers(lat, lon, pad float64) bool {
	return lon >= p.West-pad && lon <= p.East+pad && lat >= p.South-pad && lat <= p.North+pad
}

// release is the latest release of a collection: its name and its files.
type release struct {
	Name  string
	Parts []part
}

// covering returns the files whose box holds the point.
func (r *release) covering(lat, lon, pad float64) []part {
	var out []part
	for _, p := range r.Parts {
		if p.covers(lat, lon, pad) {
			out = append(out, p)
		}
	}
	return out
}

// stacLink is a link in a catalog or collection.
type stacLink struct {
	Rel  string `json:"rel"`
	Href string `json:"href"`
}

type stacCatalog struct {
	Latest string     `json:"latest"`
	Links  []stacLink `json:"links"`
}

type stacItem struct {
	BBox   []float64 `json:"bbox"`
	Assets map[string]struct {
		Href string `json:"href"`
	} `json:"assets"`
}

// latestRelease reads the catalog for the latest release and the files of
// the plugin's collection (places/place or addresses/address).
func (p *plugin) latestRelease(ctx context.Context, e *et.Event) (*release, error) {
	var root stacCatalog
	if err := p.getJSON(ctx, e, p.stac, &root); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(root.Latest)
	if name == "" || strings.ContainsAny(name, "/?#") {
		return nil, errors.New("the catalog names no latest release")
	}

	collection, err := resolve(p.stac, name+"/"+p.collection+"/collection.json")
	if err != nil {
		return nil, err
	}
	var col stacCatalog
	if err := p.getJSON(ctx, e, collection, &col); err != nil {
		return nil, err
	}

	rel := &release{Name: name}
	for _, l := range col.Links {
		if l.Rel != "item" {
			continue
		}
		u, err := resolve(collection, l.Href)
		if err != nil {
			continue
		}
		var item stacItem
		if err := p.getJSON(ctx, e, u, &item); err != nil {
			return nil, err
		}
		if pt, ok := itemPart(item); ok {
			rel.Parts = append(rel.Parts, pt)
		}
	}
	if len(rel.Parts) == 0 {
		return nil, fmt.Errorf("release %s lists no files of %s", name, p.collection)
	}
	return rel, nil
}

// itemPart reads a file and its box from a catalog item. The copy on AWS is
// preferred; any other HTTPS copy of the Parquet file will do.
func itemPart(item stacItem) (part, bool) {
	if len(item.BBox) != 4 {
		return part{}, false
	}

	href := ""
	if a, ok := item.Assets["aws"]; ok && parquetURL(a.Href) {
		href = a.Href
	}
	if href == "" {
		for _, a := range item.Assets {
			if parquetURL(a.Href) {
				href = a.Href
				break
			}
		}
	}
	if href == "" {
		return part{}, false
	}
	return part{URL: href, West: item.BBox[0], South: item.BBox[1], East: item.BBox[2], North: item.BBox[3]}, true
}

// parquetURL reports whether the link is an HTTPS link to a Parquet file.
func parquetURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && strings.HasSuffix(u.Path, ".parquet")
}

// resolve returns ref read against base.
func resolve(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	return b.ResolveReference(r).String(), nil
}

func (p *plugin) getJSON(ctx context.Context, e *et.Event, u string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL: u, Header: amasshttp.Header{"User-Agent": []string{userAgent()}}, MaxBytes: maxCatalogBytes,
	})
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: status %d", u, resp.StatusCode)
	}
	return json.Unmarshal([]byte(resp.Body), v)
}
