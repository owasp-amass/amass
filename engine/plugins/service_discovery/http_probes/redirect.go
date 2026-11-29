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
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// noRedirects returns a copy of client that answers with a redirect instead
// of following it, so a service is stored as it answered: a host that sends
// clients elsewhere does not take on the other site's page and fingerprints.
func noRedirects(client *http.Client) *http.Client {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// redirectLocation returns the absolute http(s) URL a 3xx answer's Location
// header sends the client to, resolved against the probed URL, or "".
func redirectLocation(target string, resp *amasshttp.Response) string {
	if resp == nil || resp.StatusCode < 300 || resp.StatusCode > 399 {
		return ""
	}
	loc := strings.TrimSpace(http.Header(resp.Header).Get("Location"))
	base, err := url.Parse(target)
	if loc == "" || err != nil {
		return ""
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	u := base.ResolveReference(ref)
	if (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return ""
	}
	return u.String()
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
