// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"io"
	"strings"
)

// robotsFile is what a robots.txt names: the sitemaps (absolute URLs) and
// the disallowed paths, each once.
type robotsFile struct {
	sitemaps   []string
	disallowed []string
}

// parseRobots reads a robots.txt (RFC 9309): "field: value" lines with
// case-insensitive field names and # comments. Sitemap lines name absolute
// URLs; Disallow lines name paths, cut at a wildcard (* or $). Empty paths
// and a bare / are skipped.
func parseRobots(body string, maxDisallowed, maxSitemaps int) robotsFile {
	var f robotsFile
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(field)) {
		case "sitemap":
			if urlHost(value) != "" && !seen["s:"+value] && len(f.sitemaps) < maxSitemaps {
				seen["s:"+value] = true
				f.sitemaps = append(f.sitemaps, value)
			}
		case "disallow":
			if p := disallowPath(value); p != "" && !seen["d:"+p] && len(f.disallowed) < maxDisallowed {
				seen["d:"+p] = true
				f.disallowed = append(f.disallowed, p)
			}
		}
	}
	return f
}

// disallowPath returns a Disallow value as a path, cut at its first wildcard,
// or "" when that leaves no path beyond /.
func disallowPath(v string) string {
	if i := strings.IndexAny(v, "*$"); i >= 0 {
		v = v[:i]
	}
	if !strings.HasPrefix(v, "/") || v == "/" || strings.ContainsAny(v, " \t") {
		return ""
	}
	return v
}

// sitemapFile is what a sitemap lists: the sitemaps of an index and the pages
// of a URL set.
type sitemapFile struct {
	sitemaps []string
	pages    []string
}

type sitemapXML struct {
	Sitemaps []struct {
		Loc string `xml:"loc"`
	} `xml:"sitemap"`
	URLs []struct {
		Loc string `xml:"loc"`
	} `xml:"url"`
}

// parseSitemap reads a sitemap (sitemaps.org): an XML sitemap index or URL
// set, or a text file of one URL per line, gzip-compressed or not. Only
// http(s) URLs are kept, each once. A body that decompresses to more than
// maxBytes is not read.
func parseSitemap(body []byte, maxBytes int) sitemapFile {
	body, ok := gunzip(body, maxBytes)
	if !ok {
		return sitemapFile{}
	}

	var f sitemapFile
	seen := map[string]bool{}
	keep := func(list *[]string, loc string) {
		loc = strings.TrimSpace(loc)
		if urlHost(loc) != "" && !seen[loc] {
			seen[loc] = true
			*list = append(*list, loc)
		}
	}

	var x sitemapXML
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	if err := dec.Decode(&x); err == nil {
		for _, s := range x.Sitemaps {
			keep(&f.sitemaps, s.Loc)
		}
		for _, u := range x.URLs {
			keep(&f.pages, u.Loc)
		}
		return f
	}

	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("<")) {
		return f
	}
	for _, line := range strings.Split(string(body), "\n") {
		keep(&f.pages, line)
	}
	return f
}

// gunzip returns a gzip-compressed body decompressed, and any other body as
// it is; false when it does not decompress within maxBytes.
func gunzip(body []byte, maxBytes int) ([]byte, bool) {
	if len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
		return body, true
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, false
	}
	defer func() { _ = zr.Close() }()

	out, err := io.ReadAll(io.LimitReader(zr, int64(maxBytes)+1))
	if err != nil || len(out) > maxBytes {
		return nil, false
	}
	return out, true
}
