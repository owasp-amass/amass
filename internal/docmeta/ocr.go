// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package docmeta

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// The bounds on reading scanned pages.
const (
	// PageTimeout bounds Tesseract's reading of one page.
	PageTimeout = 2 * time.Minute
	// minDocumentText is the least text a PDF gives without its pages being
	// read as pictures: a scan carries none, or only a stamp or a page
	// number.
	minDocumentText = 200
)

// Scanned reports whether a PDF's text is too little to be its content, so
// its pages are pictures of text.
func Scanned(format, text string) bool {
	return format == FormatPDF && len(strings.TrimSpace(text)) < minDocumentText
}

// OCRPages reads each page's text with the Tesseract program at path, at
// most PageTimeout a page. On an error it returns the text of the pages read
// before it.
func OCRPages(ctx context.Context, path string, pages []PageImage) (string, error) {
	var b strings.Builder
	for i, page := range pages {
		pctx, cancel := context.WithTimeout(ctx, PageTimeout)
		cmd := exec.CommandContext(pctx, path, "stdin", "stdout", "--psm", "1")
		cmd.Stdin = bytes.NewReader(page.Data)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		cancel()
		if err != nil {
			return b.String(), fmt.Errorf("page %d of %d: tesseract: %w: %s", i+1, len(pages), err,
				strings.TrimSpace(errOut.String()))
		}
		AppendPage(&b, out.String())
	}
	return b.String(), nil
}

// AppendPage adds one page's text, separated from the page before.
func AppendPage(b *strings.Builder, text string) {
	if text = strings.TrimSpace(text); text == "" {
		return
	}
	if b.Len() > 0 {
		b.WriteString("\n\n")
	}
	b.WriteString(text)
}
