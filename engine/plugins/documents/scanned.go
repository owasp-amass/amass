// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package documents

import (
	"log/slog"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/docmeta"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// scannedText reads the text of a scanned PDF (docmeta.Scanned) from the
// pictures of its first ocr_max_pages pages with Tesseract, when it is
// installed, so a scan gives leads and the secret scanner its text like any
// document. It returns "" for a document with text of its own, or when no
// page could be read.
func (d *documents) scannedText(e *et.Event, u *oamurl.URL, format string, data []byte, text string) string {
	if !docmeta.Scanned(format, text) || d.tesseract == nil {
		return ""
	}
	path := d.tesseract()
	if path == "" {
		return ""
	}
	pages, _ := docmeta.PageImages(format, data)
	if len(pages) == 0 {
		return ""
	}
	if limit := semantics.Documents().OCRMaxPages; len(pages) > limit {
		pages = pages[:limit]
	}

	read, err := docmeta.OCRPages(e.Session.Ctx(), path, pages)
	attrs := []any{"url", u.Raw, "pages", len(pages), "chars", len(read)}
	if err != nil {
		attrs = append(attrs, "error", err.Error())
	}
	attrs = append(attrs, slog.Group("plugin", "name", d.name, "handler", d.name+"-Handler"))
	e.Session.Log().Info("scanned document read", attrs...)
	return read
}
