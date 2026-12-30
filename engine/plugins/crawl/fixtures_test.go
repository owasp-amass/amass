// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// site serves www.example.com: robots.txt keeps crawlers out of /private,
// the home page links a page that redirects, a private page, a stylesheet, a
// document, another host in scope and one outside it, and has a login form.
func site(sess *plugintest.Session, robotsStatus int) {
	html := http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}
	w := sess.Web()
	w.Handle("GET www.example.com/robots.txt", func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(robotsStatus)
		_, _ = io.WriteString(rw, "User-agent: *\nDisallow: /private\n")
	})
	w.Handle("GET www.example.com/{$}", func(rw http.ResponseWriter, _ *http.Request) {
		for k, v := range html {
			rw.Header()[k] = v
		}
		rw.Header().Set("Date", "Mon, 30 Nov 2026 22:00:00 GMT")
		rw.Header().Add("Set-Cookie", "sid=a1b2c3; Path=/; Secure; HttpOnly")
		_, _ = io.WriteString(rw, `<title>Home</title>
<a href="/about">About</a> <a href="/private/notes">Notes</a> <link rel="stylesheet" href="/style.css">
<a href="/files/plan.pdf">Plan</a> <a href="https://shop.example.com/">Shop</a>
<a href="https://partner.example.org/">Partner</a>
<script src="https://cdn.example.net/lib.js"></script>
<form action="/login" method="post"><input type="password" name="p"></form>`)
	})
	w.Handle("GET www.example.com/about", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "/about/", http.StatusMovedPermanently)
	})
	w.Handle("GET www.example.com/about/", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(rw, `<title>About</title><a href="/">Home</a>`)
	})
}

func newTestCrawler(t *testing.T) *plugin {
	t.Helper()
	c := NewCrawler().(*plugin)
	c.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	c.rules = semantics.Crawler()
	c.volatile = c.rules.VolatileHeaderSet()
	return c
}

// webEvent returns an active session scoped to example.com and the event for
// the web service on port 443 of www.example.com.
func webEvent(t *testing.T) (*plugintest.Session, *plugintest.Dispatcher, *et.Event) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Config().Active = true
	sess.Scope().AddDomain("example.com")
	d := &plugintest.Dispatcher{}
	serv := support.ServiceWithIdentifier("www.example.com", "tcp", 443)
	serv.Type = "web-service"
	return sess, d, &et.Event{Entity: sess.Asset(t, serv), Session: sess, Dispatcher: d}
}

func related(t *testing.T, sess *plugintest.Session, from *dbt.Entity, label string) []*dbt.Entity {
	t.Helper()
	ctx := context.Background()
	edges, _ := sess.DB().OutgoingEdges(ctx, from, time.Time{}, label)
	var out []*dbt.Entity
	for _, e := range edges {
		if a, err := sess.DB().FindEntityById(ctx, e.ToEntity.ID); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func responses(t *testing.T, sess *plugintest.Session, ent *dbt.Entity) []*oamurl.HTTPResponseProperty {
	t.Helper()
	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, "http_response")
	if err != nil {
		return nil
	}
	var out []*oamurl.HTTPResponseProperty
	for _, tag := range tags {
		if p, ok := tag.Property.(*oamurl.HTTPResponseProperty); ok {
			out = append(out, p)
		}
	}
	return out
}

func urlEntity(t *testing.T, sess *plugintest.Session, raw string) *dbt.Entity {
	t.Helper()
	ent, err := sess.DB().CreateAsset(context.Background(), support.RawURLToOAM(raw))
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

// webFilesDone stores host's web service as the Robots-Sitemaps plugin
// leaves it once it has read the host's robots.txt and sitemaps.
func webFilesDone(t *testing.T, sess *plugintest.Session, host string) {
	t.Helper()
	ctx := context.Background()
	fq, err := sess.DB().CreateAsset(ctx, &oamdns.FQDN{Name: host})
	if err != nil {
		t.Fatal(err)
	}
	serv := support.ServiceWithIdentifier(host, "tcp", 443)
	serv.Type = "web-service"
	svc := sess.Asset(t, serv)
	if _, err := sess.DB().CreateEdge(ctx, &dbt.Edge{Relation: &oamgen.PortRelation{Name: "port", PortNumber: 443,
		Protocol: "tcp"}, FromEntity: fq, ToEntity: svc}); err != nil {
		t.Fatal(err)
	}
	support.MarkAssetMonitored(sess, svc, &et.Source{Name: webFilesSource})
}
