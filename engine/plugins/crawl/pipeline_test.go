// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/crawl"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/webfiles"
	"github.com/owasp-amass/amass/v5/engine/registry"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// One web service sent through the built pipeline reaches Robots-Sitemaps
// (position 41) before the crawler (position 46): the crawler reads the page
// only the sitemap lists, and robots.txt is fetched once for both plugins.
func TestRobotsSitemapsThenCrawlerPipeline(t *testing.T) {
	for _, name := range []string{"asset", "phased"} {
		t.Run(name, func(t *testing.T) {
			sess := plugintest.NewSession(t)
			sess.TTL(60)
			sess.Config().Active = true
			sess.Scope().AddDomain("example.com")
			// this tests the order of the handlers, not the expansion policy
			sess.Config().DefaultTransformations = &config.Transformation{Reach: config.ReachAny}

			w := sess.Web()
			w.Reply("GET www.example.com/robots.txt", http.StatusOK,
				"User-agent: *\nDisallow: /private\nSitemap: https://www.example.com/sitemap.xml\n")
			w.Reply("GET www.example.com/sitemap.xml", http.StatusOK,
				`<urlset><url><loc>https://www.example.com/hidden</loc></url></urlset>`)
			w.Handle("GET www.example.com/{$}", func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(rw, `<title>Home</title><a href="/about">About</a>`)
			})
			for _, p := range []string{"about", "hidden"} {
				w.Handle("GET www.example.com/"+p, func(rw http.ResponseWriter, _ *http.Request) {
					rw.Header().Set("Content-Type", "text/html")
					_, _ = io.WriteString(rw, `<title>`+p+`</title>`)
				})
			}

			reg := registry.NewRegistry(slog.New(slog.NewTextHandler(io.Discard, nil)))
			for _, p := range []et.Plugin{webfiles.NewRobots(), crawl.NewCrawler()} {
				if err := p.Start(reg); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Stop)
			}

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			build := reg.BuildAssetPipeline
			if name == "phased" {
				build = reg.BuildPhasedPipeline
			}
			ap, err := build(ctx, oam.Service)
			if err != nil {
				t.Fatalf("the pipeline was not built: %v", err)
			}

			serv := support.ServiceWithIdentifier("www.example.com", "tcp", 443)
			serv.Type = "web-service"
			d := &plugintest.Dispatcher{}
			exit := make(chan *et.EventDataElement, 1)
			ede := et.NewEventDataElement(&et.Event{Name: "www.example.com",
				Entity: sess.Asset(t, serv), Session: sess, Dispatcher: d})
			ede.Exit = exit
			if err := ap.Queue.Append(ede); err != nil {
				t.Fatalf("the event was not queued: %v", err)
			}
			select {
			case <-exit:
			case <-time.After(20 * time.Second):
				t.Fatal("the event did not leave the pipeline")
			}

			reqs := w.Requests()
			for _, want := range []string{"GET www.example.com/", "GET www.example.com/about",
				"GET www.example.com/sitemap.xml", "GET www.example.com/hidden"} {
				if !slices.Contains(reqs, want) {
					t.Errorf("%s was not sent: %v", want, reqs)
				}
			}
			var robots int
			for _, r := range reqs {
				if r == "GET www.example.com/robots.txt" {
					robots++
				}
			}
			if robots != 1 {
				t.Errorf("robots.txt was fetched %d times: %v", robots, reqs)
			}
		})
	}
}
