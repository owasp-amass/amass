// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package documents

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// scannedPDF is a PDF with no text of its own, only the picture of one page.
func scannedPDF() string {
	jpg := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9}
	return fmt.Sprintf("%%PDF-1.4\n5 0 obj\n<< /Type /XObject /Subtype /Image /Width 1700 /Height 2200 "+
		"/Filter /DCTDecode /Length %d >>\nstream\n%s\nendstream\nendobj\n%%%%EOF\n", len(jpg), jpg)
}

// A scanned PDF's page is read with Tesseract, and what its text names is
// linked from the File and dispatched like any document's text.
func TestScannedDocumentLeads(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the OCR program")
	}
	fake := filepath.Join(t.TempDir(), "tesseract")
	script := "#!/bin/sh\ncat >/dev/null\necho 'Help desk: helpdesk@example.com, VPN at vpn.example.com'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	f := newFixture(t, http.StatusOK, scannedPDF())
	f.d.tesseract = func() string { return fake }
	raw := "https://www.example.com/files/scan.pdf"
	if err := f.d.check(f.event(t, raw)); err != nil {
		t.Fatal(err)
	}
	fent := f.file(t, raw)
	if fent == nil {
		t.Fatal("no File stored")
	}
	got := neighbors(t, f, fent, "contains")
	for _, want := range []string{"email:helpdesk@example.com", "vpn.example.com"} {
		if !slices.Contains(got, want) {
			t.Errorf("contains %v, missing %s", got, want)
		}
	}
	if !slices.Contains(f.disp.Names(), "vpn.example.com") {
		t.Errorf("dispatched %v", f.disp.Names())
	}
}

// Without Tesseract a scan gives no text, and nothing fails.
func TestScannedDocumentWithoutTesseract(t *testing.T) {
	f := newFixture(t, http.StatusOK, scannedPDF())
	f.d.tesseract = func() string { return "" }
	raw := "https://www.example.com/files/scan.pdf"
	if err := f.d.check(f.event(t, raw)); err != nil {
		t.Fatal(err)
	}
	if f.file(t, raw) == nil {
		t.Fatal("no File stored")
	}
	if got := neighbors(t, f, f.file(t, raw), "contains"); slices.Contains(got, "vpn.example.com") {
		t.Errorf("contains %v without OCR", got)
	}
}
