// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/crawl"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"golang.org/x/net/publicsuffix"
)

// maxSitePages is the most pages of one site that are read from the CROWler
// and stored.
const maxSitePages = 1000

// cleanupTimeout bounds removing a site's Source once its job is over, which
// is done even when the session or the wait has ended.
const cleanupTimeout = 30 * time.Second

// partialTimeout bounds reading and storing what a crawl read before a time
// limit stopped it, which is done after the wait has ended.
const partialTimeout = 5 * time.Minute

// job is one site's crawl by the CROWler: the site is handed over as a
// Source, its crawl is waited for, the pages it read are stored, and the
// Source is removed. A site the CROWler cannot crawl is given back to the
// built-in crawler.
type job struct {
	p      *plugin
	e      *et.Event
	client *Client
	host   string
	wait   time.Duration
	back   func(why string)
	once   sync.Once
	// own is set when the event is of the host's own web service, which is
	// then marked as crawled by the CROWler
	own bool
	// kept is what the CROWler gave of the site's pages (store)
	kept keeps
	// unanswered are the pages the CROWler's browser got no answer for, each
	// with why (Object.NoAnswer): nothing of them is stored
	unanswered map[string]string
	// stopped is why the crawl did not finish, when a time limit stopped it
	// and the pages it had read by then were stored
	stopped string
	// queued is how long the site waited its turn in the CROWler's own
	// queue, which does not count against wait
	queued time.Duration
	// shot is set when the site's start page was marked with its screenshot,
	// an image written since added, when the site was handed over
	shot  bool
	added time.Time
}

// errGivenBack is why a site goes back to the built-in crawler. timeLimit
// marks a crawl that a time limit stopped, Amass's wait or the CROWler's
// own: the pages it read until then are stored, and with any the site is
// not given back.
type errGivenBack struct {
	why       string
	timeLimit bool
}

func (e *errGivenBack) Error() string { return e.why }

func givenBack(format string, a ...any) error { return &errGivenBack{why: fmt.Sprintf(format, a...)} }

// outOfTime is givenBack for a crawl that a time limit stopped.
func outOfTime(format string, a ...any) error {
	return &errGivenBack{why: fmt.Sprintf(format, a...), timeLimit: true}
}

// libraries returns what the CROWler's detection rules found with a version
// as the libraries of a page: a rule's object name is the library's key.
func libraries(found []Detected) []crawl.Library {
	out := make([]crawl.Library, 0, len(found))
	for _, d := range found {
		out = append(out, crawl.Library{Key: d.Name, Version: d.Version})
	}
	return out
}

// challenged is givenBack for a site whose protection sent the CROWler's
// browser a challenge in place of pages: the built-in crawler, which asks
// as a plain client, may be answered with the site.
func challenged(st crawl.Stored) error {
	return givenBack("the site sent the CROWler's browser a challenge in place of %d of its pages", st.Challenged)
}

// noAnswer is givenBack for a site the CROWler's browser got no answer from:
// the built-in crawler, which reads a site whatever its certificate, may.
func (j *job) noAnswer() error {
	why := "the CROWler's browser got no answer from the site"
	switch j.unanswered[crawl.PageURL(j.site())] {
	case "tls":
		why = "the CROWler's browser refused the site's certificate"
	case "dns":
		why = "the CROWler's browser could not find the site's address"
	}
	return givenBack("%s", why)
}

// timedOut reports whether a Source's crawl was stopped by the CROWler's own
// time limit (its crawler.processing_timeout), which it records as a
// cancelled crawl or as an error that names a timeout.
func timedOut(s Source) bool {
	return strings.HasPrefix(s.State, "cancel") || strings.Contains(strings.ToLower(s.LastError), "timeout")
}

func (j *job) site() string { return "https://" + j.host + "/" }

// run does the job within its budget. The configuration's wait bounds the
// crawl itself, from when the CROWler begins it (finished).
func (j *job) run(ctx context.Context) {
	sess := j.e.Session
	start := time.Now()
	attrs := []any{"host", j.host}
	st, added, err := j.crawl(ctx)
	if added {
		// removed whatever became of the crawl, so a failed Source is not
		// tried again by the CROWler every few minutes for good
		cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		if rerr := j.client.Remove(cctx, j.site()); rerr != nil {
			attrs = append(attrs, "source_not_removed", rerr.Error())
		}
		ccancel()
	}
	// queued is the time the site waited its turn with the CROWler, took
	// the time from then on: the crawl, and reading and storing its pages
	attrs = append(attrs, "queued", j.queued.Round(time.Second).String(),
		"took", (time.Since(start) - j.queued).Round(time.Second).String(),
		slog.Group("plugin", "name", j.p.name, "handler", j.p.name+"-Handler"))

	if err != nil {
		why := err.Error()
		var gb *errGivenBack
		if !errors.As(err, &gb) {
			why = "the CROWler could not crawl it: " + why
		}
		sess.Log().Info("site not crawled by the CROWler", append(attrs, "reason", why)...)
		if !sess.Done() {
			j.once.Do(func() { j.back(why) })
		}
		return
	}
	// the site is the CROWler's for its TTL: a later event leaves it alone
	if j.own {
		support.MarkAssetMonitored(sess, j.e.Entity, j.p.source)
	}
	// pages_read are the pages whose HTML was read, as the built-in crawler
	// reads a page; answers the pages stored with their status and headers;
	// calls the addresses the pages' scripts asked for, taken as links;
	// objects what the CROWler gave of the pages: how many web objects, and
	// of those how many with a page's HTML, with the browser's network log,
	// with an answer's status, and with a value of another type than is read
	k := j.kept
	if j.stopped != "" {
		// the pages are those read before a time limit stopped the crawl
		attrs = append(attrs, "stopped", j.stopped)
	}
	sess.Log().Info("site crawled by the CROWler", append(attrs, "pages", st.Pages, "links", st.Links,
		"pages_read", st.Read, "answers", st.Answers, "unanswered", len(j.unanswered), "calls", st.Calls,
		"calls_read", st.CallsRead, "scripts_read", st.ScriptsRead, "libraries", st.Libraries, "products", st.Products,
		"screenshot", j.shot, slog.Group("objects", "given", k.objects, "html", k.html,
			"log", k.logs, "status", k.statuses, "odd", k.odd), k.weight())...)
}

// crawl hands the site over, waits for its crawl and stores its pages. It
// reports what was stored and whether a Source was added, which the caller
// then removes.
func (j *job) crawl(ctx context.Context) (st crawl.Stored, added bool, err error) {
	site := j.site()
	// A Source left by a run that ended early is removed first, so that what
	// is read is this crawl's. A Source of the same site that Amass did not
	// add is the CROWler's owner's: it is left alone, and so is the site.
	srcs, err := j.client.Sources(ctx, site)
	if err != nil {
		return st, false, err
	}
	for _, s := range srcs {
		if !SameSite(s.URL, site) {
			continue
		}
		if !s.Ours {
			return st, false, givenBack("the CROWler holds a source for the site that Amass did not add")
		}
		if err := j.client.Remove(ctx, s.URL); err != nil {
			return st, false, err
		}
	}

	j.added = time.Now()
	id, err := j.client.Add(ctx, site, "OWASP Amass: "+j.host)
	if err != nil {
		return st, false, err
	}
	if err := j.finished(ctx, id); err != nil {
		var gb *errGivenBack
		if !errors.As(err, &gb) || !gb.timeLimit {
			return st, true, err
		}
		// A crawl that a time limit stopped read pages until then, which the
		// CROWler keeps: they are stored, and with any the site is not given
		// back. The wait may be over, so this has a time of its own.
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), partialTimeout)
		defer cancel()
		st, _ = j.store(pctx, id)
		switch {
		case st.Challenged > 0:
			return st, true, challenged(st)
		case st.Pages == 0 && len(j.unanswered) > 0:
			return st, true, j.noAnswer()
		case st.Pages == 0:
			return st, true, err
		}
		j.stopped = gb.why
		return st, true, nil
	}

	// what was stored before an error is handed on all the same
	st, err = j.store(ctx, id)
	switch {
	case st.Challenged > 0:
		return st, true, challenged(st)
	case st.Pages > 0:
		return st, true, nil
	case err != nil:
		return st, true, err
	case len(j.unanswered) > 0:
		return st, true, j.noAnswer()
	}
	// a crawl that finished with nothing may be a CROWler that cannot browse
	return st, true, givenBack("the CROWler read no page of it")
}

// store reads what the Source's crawl found and stores it. The Source's
// pages give each page's title and links. Its web objects hold each page as
// the browser built it and the answers the browser got. A page whose web
// object holds the page's own answer is stored from it, read as the built-in
// crawler reads a page it fetched; any other page is stored with its title
// and links alone, since what the browser was sent for it is not known. A
// page the browser got no answer for is not stored: what the CROWler holds of
// it is the browser's own error page.
func (j *job) store(ctx context.Context, id uint64) (crawl.Stored, error) {
	var pages []Page
	var err error
	for offset, more := 0, true; more && len(pages) < maxSitePages; offset += pagesLimit {
		var batch []Page
		if batch, more, err = j.client.Pages(ctx, id, offset); err != nil {
			break
		}
		pages = append(pages, batch[:min(len(batch), maxSitePages-len(pages))]...)
	}
	// the pages, by their URL as the crawl compares pages
	known := make(map[string]*Page, len(pages))
	for i := range pages {
		if key := crawl.PageURL(pages[i].URL); key != "" && known[key] == nil {
			known[key] = &pages[i]
		}
	}

	rec := crawl.NewRecorder(j.e, j.p.name, j.p.source, j.host)
	done := make(map[string]bool, len(known))
	j.unanswered = map[string]string{}
	kept, all := &j.kept, false
	*kept = keeps{}
	if len(known) > 0 {
		_, oerr := j.client.Objects(ctx, id, j.e.Session.TmpDir(), func(o Object) error {
			kept.count(o)
			doc, key := pageOf(o, known)
			if doc == nil && o.NoAnswer != "" {
				// what the browser showed is its own error page: neither
				// its title nor its HTML is the site's
				if key := crawl.PageURL(o.Page); known[key] != nil && !done[key] {
					done[key] = true
					j.unanswered[key] = o.NoAnswer
				}
				return ctx.Err()
			}
			// the newest object of a page is given first, and is the page
			if doc == nil || done[key] {
				return ctx.Err()
			}
			pg := known[key]
			done[key] = true
			rec.Page(ctx, crawl.Rendered{URL: pg.URL, Title: pg.Title, ContentType: cmp.Or(doc.Type, pg.Type),
				HTML: []byte(o.HTML), Status: doc.Status, Headers: doc.Headers, Links: append(o.Links, pg.Links...),
				Calls: o.Calls, Scripts: o.Scripts, Libraries: libraries(o.Libraries)})
			return ctx.Err()
		})
		all = oerr == nil
		// without them, the pages are stored with their titles and links
		if oerr != nil && ctx.Err() == nil {
			j.e.Session.Log().Info("the CROWler's web objects were not all read", "host", j.host, "error",
				oerr.Error(), slog.Group("plugin", "name", j.p.name, "handler", j.p.name+"-Handler"))
		}
	}
	for i := range pages {
		pg := &pages[i]
		key := crawl.PageURL(pg.URL)
		if key == "" || done[key] || ctx.Err() != nil {
			continue
		}
		done[key] = true
		rec.Page(ctx, crawl.Rendered{URL: pg.URL, Title: pg.Title, ContentType: pg.Type, Links: pg.Links})
	}
	// the image the CROWler took of the site's start page, when the folder
	// it writes its screenshots to is named and holds one, and the page is
	// not the browser's own error page
	name := screenshotOf(j.e.Session.Config().CROWler.CROWlerImages(), id, j.site(), j.added)
	if name != "" && j.unanswered[crawl.PageURL(j.site())] == "" {
		j.shot = rec.Screenshot(ctx, j.site(), name)
	}
	// the scripts the pages load and what the pages called for data are
	// asked by Amass itself, once the pages are stored, for what the
	// answers disclose
	rec.ReadCalls(ctx)
	st := rec.Done()
	// what the CROWler does not keep is known once all it kept was read
	if all && st.Pages > 0 {
		j.p.hint(j.e.Session, *kept)
	}
	return st, err
}

// pageOf returns the page of known that a web object is of, as the page's own
// answer, the latest of the documents the browser was answered with that is
// the page, and its key in known. It returns nil when the object is of no
// page of known, or holds no answer for its page (a redirect to another).
func pageOf(o Object, known map[string]*Page) (*Answer, string) {
	key := crawl.PageURL(o.Page)
	if key == "" || known[key] == nil {
		return nil, ""
	}
	for i := len(o.Documents) - 1; i >= 0; i-- {
		if crawl.PageURL(o.Documents[i].URL) == key {
			return &o.Documents[i], key
		}
	}
	return nil, ""
}

// keeps counts what a CROWler gave of a site's pages: its web objects, how
// many hold their page's HTML, how many the browser's network log, how many
// an answer's status, and how many held a value of another type than is
// read, with the first such value's name.
type keeps struct {
	objects, html, logs, statuses, odd int
	oddValue                           string
	// what the kept pages weigh: their HTML, and the requests kept with
	// their bodies and the bodies' size by kind, when the CROWler keeps them
	htmlBytes int64
	requests  int
	bodies    map[string]int64
}

// weight returns the sizes of what was kept as log attributes, in KiB.
func (k *keeps) weight() slog.Attr {
	attrs := []any{"html_kb", k.htmlBytes >> 10, "requests", k.requests}
	for _, kind := range []string{"json", "script", "page", "style", "other"} {
		attrs = append(attrs, kind+"_kb", k.bodies[kind]>>10)
	}
	return slog.Group("kept", attrs...)
}

func (k *keeps) count(o Object) {
	k.objects++
	k.htmlBytes += int64(len(o.HTML))
	k.requests += o.Requests
	for kind, n := range o.BodyBytes {
		if k.bodies == nil {
			k.bodies = map[string]int64{}
		}
		k.bodies[kind] += n
	}
	if o.Odd != "" {
		k.odd++
		k.oddValue = cmp.Or(k.oddValue, o.Odd)
	}
	if o.HTML != "" {
		k.html++
	}
	if len(o.Documents) > 0 {
		k.logs++
	}
	for _, d := range o.Documents {
		if d.Status != 0 {
			k.statuses++
			break
		}
	}
}

// pollFailures is how many times in a row asking after a crawl may fail
// before the site is given back.
const pollFailures = 4

// finished waits for the CROWler to finish the Source's crawl. A Source
// first waits its turn in the CROWler's own queue, for as long as the run
// has other work or its background hold lasts; the configuration's wait
// bounds the crawl from when the CROWler begins it. The Source is asked
// after together with the session's others (Client.Watch). An error says
// why the site goes back to the built-in crawler.
func (j *job) finished(ctx context.Context, id uint64) error {
	sess := j.e.Session
	// one request a round covers every site of the registered domain
	under := j.host
	if dom, err := publicsuffix.EffectiveTLDPlusOne(j.host); err == nil {
		under = dom
	}
	news, stop := j.client.Watch(id, under)
	defer stop()

	began := time.Now()
	var limit <-chan time.Time // the wait, which starts with the crawl
	for failed := 0; ; {
		var r Report
		select {
		case <-ctx.Done():
			switch {
			case sess.Done():
				return givenBack("the session ended")
			case limit == nil:
				j.queued = time.Since(began)
				return givenBack("the CROWler did not begin its crawl in the time a site's job has")
			}
			return outOfTime("its crawl did not finish in the time a site's job has")
		case <-limit:
			return outOfTime("its crawl did not finish within %s (options.crowler wait)", j.wait)
		case r = <-news:
		}

		switch {
		case r.Err != nil:
			if failed++; failed < pollFailures {
				continue
			}
			return r.Err
		case r.Gone:
			return givenBack("the CROWler no longer holds its source")
		}
		failed = 0
		s := r.Source
		if limit == nil {
			j.queued = time.Since(began)
			if s.Queued() {
				// its turn has not come: the run waits for that no longer
				// than it waits for other background work
				if support.BackgroundHeld(sess) {
					return givenBack("the CROWler had not begun its crawl when the run's other work was done " +
						"(options.background_hold)")
				}
				continue
			}
			tm := time.NewTimer(j.wait)
			defer tm.Stop()
			limit = tm.C
		}
		switch {
		case s.Done():
			return nil
		case s.Failed():
			why := "its crawl ended as " + s.State
			if s.LastError != "" {
				why += ": " + support.Clip(s.LastError, 200)
			}
			return &errGivenBack{why: why, timeLimit: timedOut(s)}
		}
	}
}
