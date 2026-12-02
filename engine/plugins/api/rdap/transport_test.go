// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	amassnet "github.com/owasp-amass/amass/v5/internal/net"
)

// Registration records are read only from a registry whose certificate
// checks out, and never from an address inside the engine's network.
func TestTransportChecksTheRegistry(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"objectClassName":"domain","ldhName":"example.net"}`)
	}))
	t.Cleanup(srv.Close)

	client := &http.Client{Transport: newTransport()}
	get := func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/domain/example.net", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}

	// the test server's certificate is signed by no authority the client knows
	var cert *tls.CertificateVerificationError
	if err := get(amassnet.WithInternalDestinations(context.Background())); !errors.As(err, &cert) {
		t.Errorf("a registry with an unknown certificate gave %v, want a certificate error", err)
	}
	if err := get(context.Background()); !errors.Is(err, amassnet.ErrInternalAddress) {
		t.Errorf("a registry at a loopback address gave %v, want ErrInternalAddress", err)
	}
}
