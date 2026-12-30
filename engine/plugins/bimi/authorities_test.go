// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package bimi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
)

// updateMarkRootsEnv, set to 1, makes TestMarkRootsAreCurrent fetch every
// root the catalog names from its authority, write it to roots/ and record
// its fingerprint in the catalog.
const updateMarkRootsEnv = "AMASS_UPDATE_MARK_ROOTS"

// published writes a fingerprint as authorities publish them: capitals, in
// pairs, with colons.
func published(fp string) string {
	var pairs []string
	for i := 0; i+2 <= len(fp); i += 2 {
		pairs = append(pairs, strings.ToUpper(fp[i:i+2]))
	}
	return strings.Join(pairs, ":")
}

// fetchRoot downloads a root, in PEM or DER, and returns it when it is what
// a root is: a certificate authority's certificate, signed by itself.
func fetchRoot(url string) (*x509.Certificate, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, err
	}
	return cert, isRoot(cert)
}

// isRoot returns why a certificate is no root, or nil.
func isRoot(cert *x509.Certificate) error {
	if !cert.IsCA {
		return fmt.Errorf("%s is no certificate authority's certificate", cert.Subject.CommonName)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return fmt.Errorf("%s is not signed by itself: %w", cert.Subject.CommonName, err)
	}
	return nil
}

// The catalog and the files in roots/ say the same: every file is a root
// the catalog names, with the fingerprint the catalog gives, and every
// fingerprint in the catalog has its file. With AMASS_UPDATE_MARK_ROOTS=1
// the roots are fetched and the fingerprints recorded first; each is
// printed for comparison with the authority's own page.
func TestMarkRootsAreCurrent(t *testing.T) {
	if os.Getenv(updateMarkRootsEnv) == "1" {
		updateMarkRoots(t)
	}

	raw, err := os.ReadFile("mark_authorities.json")
	if err != nil {
		t.Fatal(err)
	}
	var c authorityCatalog
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.Source, "https://") || len(c.Authorities) == 0 {
		t.Fatalf("the catalog names no source or no authority")
	}

	named := map[string]markRoot{}
	for _, a := range c.Authorities {
		for _, r := range a.Roots {
			if _, twice := named[r.File]; twice {
				t.Errorf("%s is named twice", r.File)
			}
			named[r.File] = r

			data, err := os.ReadFile(filepath.Join("roots", r.File))
			if r.SHA256 == "" {
				if err == nil {
					t.Errorf("roots/%s is here, and the catalog gives no fingerprint for it: it is not trusted", r.File)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: the catalog gives a fingerprint for %s, which is not here", a.Name, r.File)
				continue
			}
			block, _ := pem.Decode(data)
			if block == nil {
				t.Errorf("roots/%s holds no certificate", r.File)
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Errorf("roots/%s: %v", r.File, err)
				continue
			}
			if err := isRoot(cert); err != nil {
				t.Errorf("roots/%s: %v", r.File, err)
			}
			if !sameFingerprint(r.SHA256, fingerprint(cert)) {
				t.Errorf("roots/%s has the fingerprint %s, and the catalog gives %s", r.File, fingerprint(cert), r.SHA256)
			}
			if time.Now().After(cert.NotAfter) {
				t.Errorf("roots/%s ended on %s", r.File, cert.NotAfter.Format(time.DateOnly))
			}
		}
	}

	files, err := os.ReadDir("roots")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if _, ok := named[f.Name()]; !ok && f.Name() != "README.md" {
			t.Errorf("roots/%s is named by no authority in the catalog", f.Name())
		}
	}

	if _, err := loadAuthorities(); err != nil {
		t.Error(err)
	}
}

// updateMarkRoots fetches every root, writes it as PEM and records its
// fingerprint in the catalog's text, which is otherwise left as written.
func updateMarkRoots(t *testing.T) {
	raw, err := os.ReadFile("mark_authorities.json")
	if err != nil {
		t.Fatal(err)
	}
	var c authorityCatalog
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}

	text := string(raw)
	for _, a := range c.Authorities {
		for _, r := range a.Roots {
			cert, err := fetchRoot(r.URL)
			if err != nil {
				t.Errorf("%s: %s: %v", a.Name, r.URL, err)
				continue
			}
			out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
			if err := os.WriteFile(filepath.Join("roots", r.File), out, 0o644); err != nil {
				t.Fatal(err)
			}

			fp := fingerprint(cert)
			entry := regexp.MustCompile(`("file":\s*"` + regexp.QuoteMeta(r.File) + `"[^}]*"sha256":\s*")[^"]*(")`)
			if !entry.MatchString(text) {
				t.Fatalf("the catalog's entry for %s was not found", r.File)
			}
			text = entry.ReplaceAllString(text, "${1}"+fp+"${2}")

			t.Logf("%s: %s, valid to %s\n  SHA-256 %s\n  compare with %s", a.Name, cert.Subject.CommonName,
				cert.NotAfter.Format(time.DateOnly), published(fp), a.Documentation)
		}
	}
	if err := os.WriteFile("mark_authorities.json", []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Log("the roots are fetched: compare each fingerprint above with its authority's page before committing them")
}

func TestSameFingerprint(t *testing.T) {
	const fp = "00aabbccddeeff00112233445566778899aabbccddeeff00112233445566ff"
	for _, other := range []string{fp, strings.ToUpper(fp), published(fp), strings.ReplaceAll(published(fp), ":", " ")} {
		if !sameFingerprint(fp, other) {
			t.Errorf("%q is not read as %q", other, fp)
		}
	}
	if sameFingerprint(fp, strings.Replace(fp, "ff", "fe", 1)) || sameFingerprint("", "") || sameFingerprint("", fp) {
		t.Error("fingerprints that differ, or none, were read as the same")
	}
	if got := published("00aabb"); got != "00:AA:BB" {
		t.Errorf("published = %q", got)
	}
}

// authority makes a root, and a mark certificate for the names under it.
func authority(t *testing.T, name string, names ...string) (root, leaf *x509.Certificate) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if root, err = x509.ParseCertificate(rootDER); err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{Organization: []string{"Example Corp"}},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{support.OIDBIMIKeyUsage}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if leaf, err = x509.ParseCertificate(leafDER); err != nil {
		t.Fatal(err)
	}
	return root, leaf
}

// A mark certificate is verified under the authority that issued it, and
// under no other: not the system's authorities, which issue none, and not
// another mark authority.
func TestAMarkCertificateIsVerifiedUnderItsAuthority(t *testing.T) {
	root, leaf := authority(t, "Example Verified Mark Root", "example.com")
	other, _ := authority(t, "Another Verified Mark Root", "example.com")
	if err := isRoot(root); err != nil {
		t.Fatal(err)
	}
	if err := isRoot(leaf); err == nil {
		t.Error("a mark certificate was read as a root")
	}

	pool := func(certs ...*x509.Certificate) *x509.CertPool {
		p := x509.NewCertPool()
		for _, c := range certs {
			p.AddCert(c)
		}
		return p
	}
	chain := []*x509.Certificate{leaf}
	if !support.ChainVerifiedUnder(chain, pool(root)) {
		t.Error("the certificate was not verified under the authority that issued it")
	}
	if !support.ChainVerifiedUnder(chain, pool(other, root)) {
		t.Error("the certificate was not verified among several authorities")
	}
	if support.ChainVerifiedUnder(chain, pool(other)) {
		t.Error("the certificate was verified under another authority")
	}
	if support.ChainVerifiedUnder(chain, pool()) {
		t.Error("the certificate was verified under no authority")
	}
	if support.ChainVerified(chain) {
		t.Error("the certificate was verified under the system's authorities")
	}
	if bytes.Equal(root.Raw, other.Raw) || fingerprint(root) == fingerprint(other) {
		t.Error("two roots have one fingerprint")
	}
}
