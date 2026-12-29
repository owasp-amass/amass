// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package bimi

import (
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
)

// The authorities that issue mark certificates, and the files of their
// roots. See mark_authorities.json for what each field is and where the
// list comes from.
//
//go:embed mark_authorities.json
var authoritiesJSON []byte

//go:embed roots
var rootFiles embed.FS

type markRoot struct {
	File   string `json:"file"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type markAuthority struct {
	Name          string     `json:"name"`
	Documentation string     `json:"documentation"`
	Roots         []markRoot `json:"roots"`
}

type authorityCatalog struct {
	About       string          `json:"_about"`
	Source      string          `json:"_source"`
	Authorities []markAuthority `json:"authorities"`
}

func loadAuthorities() (authorityCatalog, error) {
	var c authorityCatalog
	if err := json.Unmarshal(authoritiesJSON, &c); err != nil {
		return c, err
	}
	for _, a := range c.Authorities {
		if a.Name == "" || !strings.HasPrefix(a.Documentation, "https://") || len(a.Roots) == 0 {
			return c, fmt.Errorf("authority %q: a name, its documentation and a root are required", a.Name)
		}
		for _, r := range a.Roots {
			if r.File == "" || strings.ContainsAny(r.File, `/\`) || !strings.HasSuffix(r.File, ".pem") ||
				!strings.HasPrefix(r.URL, "https://") {
				return c, fmt.Errorf("authority %s: the root %q needs a file name ending in .pem and an https URL", a.Name, r.File)
			}
		}
	}
	return c, nil
}

// fingerprint is the SHA-256 fingerprint of a certificate, in lower-case
// hexadecimal without separators, as the catalog writes it.
func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// sameFingerprint compares a fingerprint as the catalog writes it with one
// written with colons, spaces or capitals, as authorities publish them.
func sameFingerprint(a, b string) bool {
	clean := func(s string) string {
		return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(s))
	}
	return a != "" && clean(a) == clean(b)
}

// rootCertificate reads the one certificate a root's file holds.
func rootCertificate(file string) (*x509.Certificate, error) {
	data, err := rootFiles.ReadFile("roots/" + file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s holds no certificate", file)
	}
	return x509.ParseCertificate(block.Bytes)
}

// markRoots are the roots a mark certificate's chain is verified against:
// those the catalog names with a fingerprint, whose file is here and has
// that fingerprint. It is nil while there is none, and a mark certificate
// is then checked as any other certificate is, against the system's
// authorities, under which none was issued.
var markRoots = sync.OnceValue(func() *x509.CertPool {
	c, err := loadAuthorities()
	if err != nil {
		return nil
	}
	pool, n := x509.NewCertPool(), 0
	for _, a := range c.Authorities {
		for _, r := range a.Roots {
			if r.SHA256 == "" {
				continue
			}
			if cert, err := rootCertificate(r.File); err == nil && sameFingerprint(r.SHA256, fingerprint(cert)) {
				pool.AddCert(cert)
				n++
			}
		}
	}
	if n == 0 {
		return nil
	}
	return pool
})
