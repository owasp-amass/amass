// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package docmeta

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

// The readers below take a document or an image a web server sent. Each
// fuzz test holds its reader to what the plugins rely on, whatever the
// bytes: it returns, what it returns is text, and no field or body is
// larger than its bound. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.

func checkMetadata(t *testing.T, m Metadata) {
	t.Helper()
	fields := append([]string{m.Title, m.Author, m.LastModifiedBy, m.Creator, m.Producer, m.Company, m.Created,
		m.Modified}, m.Usernames...)
	for _, s := range fields {
		if !utf8.ValidString(s) {
			t.Fatalf("a field is not text: %q", s)
		}
		if len(s) > maxField {
			t.Fatalf("a field of %d bytes, past the bound of %d", len(s), maxField)
		}
	}
}

func checkContent(t *testing.T, c Content) {
	t.Helper()
	if len(c.Text) > maxText {
		t.Fatalf("a text of %d bytes, past the bound of %d", len(c.Text), maxText)
	}
	if len(c.Links) > maxLinks {
		t.Fatalf("%d links, past the bound of %d", len(c.Links), maxLinks)
	}
}

func deflated(s string) string {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, _ = zw.Write([]byte(s))
	_ = zw.Close()
	return z.String()
}

func FuzzExtractPDF(f *testing.F) {
	f.Add([]byte("%PDF-1.4\n9 0 obj << /Title (Budget \\(FY26\\) draft) /Author (Jane Doe) " +
		"/Creator (C:\\\\Users\\\\jdoe\\\\budget.docx) /Producer (Example\\256 Writer) " +
		"/CreationDate (D:20240304050607-05'00') /ModDate (D:20240310) >> endobj\n" +
		"trailer << /Info 9 0 R >>\n%%EOF\n"))
	f.Add([]byte("%PDF-1.7\n5 0 obj << /Type /ObjStm /N 1 /First 5 /Filter /FlateDecode /Length 99 >>\nstream\n" +
		deflated("12 0 << /Author <FEFF005A006F00EB> /Producer (pdfTeX) >>") + "\nendstream\nendobj\n%%EOF\n"))
	f.Add([]byte("%PDF-1.7\n1 0 obj\n<< /Type /Annot /Subtype /Link /A << /S /URI " +
		"/URI (https://portal.example.com/login) >> >>\nendobj\n2 0 obj\n<< /Length 80 /Filter /FlateDecode >>\n" +
		"stream\n" + deflated("BT /F1 12 Tf 72 700 Td (Call the help desk) Tj [(VPN:)-250(vpn.example.com)] TJ ET") +
		"\nendstream\nendobj\n%%EOF\n"))
	f.Add([]byte("%PDF-1.4\n1 0 obj << /Metadata 2 0 R >>\n<x:xmpmeta><dc:creator><rdf:li>Jane</rdf:li></dc:creator>" +
		"<xmp:CreatorTool>Example</xmp:CreatorTool></x:xmpmeta>\n%%EOF"))
	// a field cut at its bound in the middle of a character
	f.Add([]byte("%PDF-1.4\n9 0 obj << /Author (a" + strings.Repeat("\xe9", 300) + ") >> endobj\n" +
		"trailer << /Info 9 0 R >>\n%%EOF\n"))
	f.Add([]byte("%PDF-1.4\n1 0 obj << /Title (unclosed \\"))
	f.Add([]byte("%PDF-1.4\nstream\nendstream stream\n<< /Filter /FlateDecode >> stream\n\x78\x9c"))
	f.Add([]byte("not a document"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if m, err := Extract(FormatPDF, data); err == nil {
			checkMetadata(t, m)
		}
		if c, err := ExtractContent(FormatPDF, data); err == nil {
			checkContent(t, c)
		}
	})
}

func FuzzExtractOOXML(f *testing.F) {
	archive := func(parts map[string]string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, body := range parts {
			w, _ := zw.Create(name)
			_, _ = w.Write([]byte(body))
		}
		_ = zw.Close()
		return buf.Bytes()
	}
	f.Add(archive(map[string]string{
		"docProps/core.xml": `<cp:coreProperties xmlns:cp="cp" xmlns:dc="dc" xmlns:dcterms="dcterms">` +
			`<dc:title>Enrollment Report</dc:title><dc:creator>Registrar</dc:creator>` +
			`<cp:lastModifiedBy>bsmith</cp:lastModifiedBy><dcterms:created>2021-09-01T12:00:00Z</dcterms:created>` +
			`</cp:coreProperties>`,
		"docProps/app.xml": `<Properties><Application>Example Writer</Application><Company>OWASP</Company></Properties>`,
		"word/document.xml": `<w:document xmlns:w="w"><w:body><w:p><w:r><w:t>Server: intra</w:t></w:r>` +
			`<w:r><w:t>net.example.com</w:t></w:r></w:p></w:body></w:document>`,
		"word/_rels/document.xml.rels": `<Relationships><Relationship Id="r1" Type="hyperlink" ` +
			`Target="https://wiki.example.com/it" TargetMode="External"/></Relationships>`,
	}))
	f.Add(archive(map[string]string{
		"xl/sharedStrings.xml":     `<sst><si><t>host.example.com</t></si></sst>`,
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row><c t="s"><v>0</v></c></row></sheetData></worksheet>`,
		"ppt/slides/slide1.xml":    `<p:sld xmlns:a="a" xmlns:p="p"><a:t>Roadmap</a:t></p:sld>`,
	}))
	f.Add(archive(map[string]string{"docProps/core.xml": "<cp:coreProperties><dc:title>unclosed"}))
	f.Add(archive(nil))
	f.Add([]byte("PK\x03\x04"))
	f.Add([]byte("not a document"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if m, err := Extract(FormatOOXML, data); err == nil {
			checkMetadata(t, m)
		}
		if c, err := ExtractContent(FormatOOXML, data); err == nil {
			checkContent(t, c)
		}
		imgs, _ := Images(FormatOOXML, data)
		if len(imgs) > maxImages {
			t.Fatalf("%d images, past the bound of %d", len(imgs), maxImages)
		}
	})
}

func FuzzReadEXIF(f *testing.F) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		tiff := sampleEXIF(order)
		f.Add(tiff)
		f.Add(jpegWithEXIF(tiff))
		f.Add(tiff[:len(tiff)/2])
	}
	// a field of bytes that are no text, cut at its bound
	f.Add(buildTIFF(binary.LittleEndian, []tag{asciiTag(tagArtist, strings.Repeat("\xff", 300))}, nil, nil))
	// an IFD at the end of the address space, a loop of IFDs, and a count
	// whose size does not fit an int32
	f.Add([]byte("II*\x00\xff\xff\xff\xff"))
	f.Add([]byte("MM\x00*\xff\xff\xff\xfe\x00\x00"))
	f.Add([]byte("II*\x00\x08\x00\x00\x00\x01\x00\x69\x87\x04\x00\x01\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("II*\x00\x08\x00\x00\x00\x01\x00\x0f\x01\x02\x00\xff\xff\xff\xff\xff\xff\xff\x7f\x00\x00\x00\x00"))
	// a value at an offset near the end of an int32, where adding its size
	// wraps on a 32-bit system
	f.Add([]byte("II*\x00\x08\x00\x00\x00\x01\x00\x0f\x01\x02\x00\x08\x00\x00\x00\xff\xff\xff\x7f\x00\x00\x00\x00"))
	f.Add([]byte("\xff\xd8\xff\xe1\x00\x02"))
	f.Add([]byte("\xff\xd8\xff\xe1\xff\xffExif\x00\x00II*\x00"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, img []byte) {
		x, err := ReadEXIF(img)
		if err != nil {
			return
		}
		for _, s := range []string{x.Make, x.Model, x.Software, x.Artist, x.Owner, x.Copyright, x.Serial, x.Taken} {
			if !utf8.ValidString(s) {
				t.Fatalf("a field is not text: %q", s)
			}
		}
		if x.HasGPS && (math.IsNaN(x.Lat) || math.IsNaN(x.Lon) || math.Abs(x.Lat) > 90 || math.Abs(x.Lon) > 180) {
			t.Fatalf("a place that is not on the globe: %v, %v", x.Lat, x.Lon)
		}
		if math.IsNaN(x.Uncertainty) || x.Uncertainty < 0 {
			t.Fatalf("an uncertainty of %v", x.Uncertainty)
		}
	})
}
