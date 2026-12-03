// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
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

// chainCert returns a self-signed certificate with the serial number.
func chainCert(t *testing.T, serial int64, name string) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// A server can send a certificate twice in its chain. The two are one
// asset, and no asset is its own issuer: the chain gives no relationship
// from the certificate to itself, which the database would refuse.
func TestCertificateChainWithARepeatedCertificate(t *testing.T) {
	sess := plugintest.NewSession(t)
	src := &et.Source{Name: "SourceA", Confidence: 90}

	leaf := chainCert(t, 4242, "www.example.com")
	issuer := chainCert(t, 4243, "ca.example.com")

	first, cert, findings := CreateCertificateChain(sess, []*x509.Certificate{leaf, leaf, issuer}, src)
	if first == nil || cert != leaf {
		t.Fatalf("the chain's first certificate was not stored: %v", first)
	}
	if len(findings) != 1 {
		t.Fatalf("the chain gave %d relationships, want the one from the certificate to its issuer", len(findings))
	}
	if f := findings[0]; f.From.ID == f.To.ID || f.From.ID != first.ID {
		t.Errorf("the relationship runs from %s to %s, want from the first certificate to another", f.From.ID, f.To.ID)
	}
}
