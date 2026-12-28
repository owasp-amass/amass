// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// issue returns a certificate signed by parent's key (its own when parent
// is nil) and the key it certifies.
func issue(t *testing.T, name string, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey,
	notAfter time.Time, names ...string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name, Organization: []string{"Acme Corporation"}},
		NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter, DNSNames: names, IsCA: ca,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// Anyone can make a certificate that names any organization and any
// domains. Only one a public authority issued is verified, and what a
// server presents is stored with the answer.
func TestChainsAreVerifiedAgainstTheAuthorities(t *testing.T) {
	soon := time.Now().Add(90 * 24 * time.Hour)
	root, rootKey := issue(t, "Example Root CA", true, nil, nil, soon)
	between, betweenKey := issue(t, "Example Issuing CA", true, root, rootKey, soon)
	leaf, _ := issue(t, "www.acme.com", false, between, betweenKey, soon, "www.acme.com")
	old, _ := issue(t, "old.acme.com", false, between, betweenKey, time.Now().Add(-24*time.Hour), "old.acme.com")

	madeUp, madeUpKey := issue(t, "Made-up Root CA", true, nil, nil, soon)
	forged, _ := issue(t, "www.acme.com", false, madeUp, madeUpKey, soon, "www.acme.com", "www.example.org")
	selfSigned, _ := issue(t, "www.acme.com", false, nil, nil, soon, "www.acme.com")

	chainRoots = x509.NewCertPool()
	chainRoots.AddCert(root)
	t.Cleanup(func() { chainRoots = nil })

	for name, tt := range map[string]struct {
		chain []*x509.Certificate
		want  bool
	}{
		"issued under a public authority":  {[]*x509.Certificate{leaf, between}, true},
		"the same, out of date":            {[]*x509.Certificate{old, between}, true},
		"without the certificate between":  {[]*x509.Certificate{leaf}, false},
		"issued under a made-up authority": {[]*x509.Certificate{forged, madeUp}, false},
		"signed by itself":                 {[]*x509.Certificate{selfSigned}, false},
		"no certificate":                   {nil, false},
	} {
		if got := ChainVerified(tt.chain); got != tt.want {
			t.Errorf("%s: verified %t, want %t", name, got, tt.want)
		}
	}

	sess := plugintest.NewSession(t)
	src := &et.Source{Name: "Example", Confidence: 100}
	good, _, _ := CreateCertificateChain(sess, []*x509.Certificate{leaf, between}, src)
	bad, _, _ := CreateCertificateChain(sess, []*x509.Certificate{forged, madeUp}, src)
	if good == nil || bad == nil {
		t.Fatal("the chains were not stored")
	}
	ctx := context.Background()
	if IssuerUnverified(ctx, sess, good) || !IssuerUnverified(ctx, sess, bad) {
		t.Errorf("unverified: the authority's %t, the made-up one's %t", IssuerUnverified(ctx, sess, good),
			IssuerUnverified(ctx, sess, bad))
	}
}
