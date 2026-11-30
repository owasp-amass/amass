// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package docmeta

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestScanned(t *testing.T) {
	if !Scanned(FormatPDF, " 3 ") || Scanned(FormatPDF, strings.Repeat("words ", 50)) || Scanned(FormatOOXML, "") {
		t.Error("scanned")
	}
}

// Tesseract reads each page, and the pages' text is joined; a failing page
// keeps the text of the pages before it.
func TestOCRPages(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the OCR program")
	}
	pages := []PageImage{{MediaType: MediaJPEG, Data: []byte{1}}, {MediaType: MediaJPEG, Data: []byte{2}}}
	fake := filepath.Join(t.TempDir(), "tesseract")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ncat >/dev/null\necho scanned words\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	text, err := OCRPages(context.Background(), fake, pages)
	if err != nil || text != "scanned words\n\nscanned words" {
		t.Errorf("OCRPages = %q, %v", text, err)
	}

	failing := filepath.Join(t.TempDir(), "tesseract")
	script := "#!/bin/sh\nif [ \"$(head -c1 | od -An -tu1 | tr -d ' ')\" = 2 ]; then exit 1; fi\necho first page\n"
	if err := os.WriteFile(failing, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if text, err := OCRPages(context.Background(), failing, pages); err == nil || text != "first page" {
		t.Errorf("a failing page: %q, %v", text, err)
	}
}
