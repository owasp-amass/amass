// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
)

// engineCertificate writes a self-signed certificate for 127.0.0.1 and its
// key as PEM files, and returns their paths and the certificate.
func engineCertificate(t *testing.T) (certFile, keyFile string, cert *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "engine.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "engine.pem"), filepath.Join(dir, "engine.key")
	for file, block := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: der},
		keyFile: {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile, cert
}

// An engine given a certificate serves HTTPS, at TLS 1.3, and nothing over
// plain HTTP; a certificate without its key keeps the engine from starting.
func TestEngineServesHTTPS(t *testing.T) {
	certFile, keyFile, cert := engineCertificate(t)
	t.Setenv("AMASS_ENGINE_TLS_CERT", certFile)
	t.Setenv("AMASS_ENGINE_TLS_KEY", keyFile)

	start := func() (*Server, net.Listener, chan error) {
		mgr := &manager{t: t, sessions: map[uuid.UUID]et.Session{}, cancelled: make(chan uuid.UUID, 1)}
		srv, err := NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)), &plugintest.Dispatcher{}, mgr)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- srv.serve(ln) }()
		return srv, ln, done
	}

	srv, ln, done := start()
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	defer client.CloseIdleConnections()

	resp, err := client.Get("https://" + ln.Addr().String() + healthPath)
	if err != nil {
		t.Fatalf("the engine did not answer over HTTPS: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Errorf("status %d, TLS %+v; want 200 over TLS 1.3", resp.StatusCode, resp.TLS)
	}

	// TLS 1.2 and plain HTTP are not spoken
	old := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}}}
	defer old.CloseIdleConnections()
	if resp, err := old.Get("https://" + ln.Addr().String() + healthPath); err == nil {
		_ = resp.Body.Close()
		t.Error("the engine answered a TLS 1.2 client")
	}
	if resp, err := http.Get("http://" + ln.Addr().String() + healthPath); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("the engine answered over plain HTTP")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != http.ErrServerClosed {
		t.Errorf("serve returned %v", err)
	}

	// a certificate without its key
	t.Setenv("AMASS_ENGINE_TLS_KEY", "")
	_, _, done = start()
	select {
	case err := <-done:
		if err == nil {
			t.Error("an engine with a certificate and no key started")
		}
	case <-time.After(5 * time.Second):
		t.Error("an engine with a certificate and no key kept serving")
	}
}
