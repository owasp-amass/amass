// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http_probes

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// sameOriginClient returns a copy of client that follows a redirect only
// while it stays on the origin (scheme, host and port) of target, at most
// support.MaxRedirects times, and answers with any other redirect instead of
// following it. A page reached on the same origin is the service's own; a host
// that sends clients to another site does not take on that site's page and
// fingerprints. The returned func gives the URL of the last request sent.
func sameOriginClient(client *http.Client, target string) (*http.Client, func() string) {
	last := target
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > support.MaxRedirects || originOf(req.URL) != originOf(via[0].URL) {
			return http.ErrUseLastResponse
		}
		last = req.URL.String()
		return nil
	}
	return &c, func() string { return last }
}

// originOf returns a URL's scheme, lowercase host and port, with the
// scheme's default port when none is given.
func originOf(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// storeRedirect records where the service redirects (Service --redirects_to-->
// URL), joined to its host (URL --domain--> FQDN), and dispatches the host
// when it is in scope, so its own service is probed.
func (hp *httpProbing) storeRedirect(e *et.Event, svc *dbt.Entity, raw string) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 15*time.Second)
	defer cancel()

	u := support.RawURLToOAM(raw)
	if u == nil {
		return
	}
	ent := support.LinkAsset(ctx, e.Session, svc, "redirects_to", u, hp.source)
	host := strings.ToLower(u.Host)
	if ent == nil || host == "" || net.ParseIP(host) != nil {
		return
	}
	fq := support.LinkAsset(ctx, e.Session, ent, "domain", &oamdns.FQDN{Name: host}, hp.source)
	if fq != nil && support.HostInScope(e, host) {
		support.ProcessFQDNsWithSource(e, []*dbt.Entity{fq}, hp.source)
	}
}
