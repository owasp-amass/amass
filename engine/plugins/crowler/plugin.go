// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package crowler hands the sites of the live web hosts in scope to a
// CROWler (github.com/pzaino/thecrowler), the heavier web crawler, which
// reads them in a browser, and stores the pages it read as the built-in
// crawler stores its own: each page from the HTML the browser built and the
// answer the browser got, as far as the CROWler keeps them (its
// crawler.collect_html and crawler.collect_events settings), and otherwise
// with its title and links. The built-in crawler (engine/plugins/crawl) stays
// the default: it gives this plugin a site only when options.crowler names a
// CROWler that is ready, and crawls the site itself whenever this plugin
// does not take it or gives it back.
package crowler

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins/crawl"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassnet "github.com/owasp-amass/amass/v6/internal/net"
	oam "github.com/owasp-amass/open-asset-model"
)

// pluginName names the plugin, its data source and its credentials.
const pluginName = "CROWler"

// maxLanes is the most sites a session with a cap keeps with a CROWler at
// once (options.crowler sites is at most this).
const maxLanes = 16

// laneBudget bounds one site's job: its turn in the CROWler's queue, the
// longest wait options.crowler takes, and the time to read and store what
// the crawl found.
const laneBudget = 12 * time.Hour

// readyFor is how long an answer about a CROWler's readiness is used, so a
// CROWler that is down is asked again, and one that comes up is used, within
// it. A var for the tests.
var readyFor = time.Minute

// readyTimeout bounds asking a CROWler whether it is ready.
const readyTimeout = 10 * time.Second

type plugin struct {
	name   string
	log    *slog.Logger
	source *et.Source
	// http asks the CROWler's API (newAPIClient)
	http  *http.Client
	lanes [maxLanes]*support.BackgroundLane
	next  atomic.Uint64

	mu sync.Mutex
	// sessions is what the plugin remembers of each session, forgotten when
	// the session ends
	sessions map[string]*memory
}

// memory is what the plugin remembers of one session: its client, whether
// its CROWler was ready when last asked, and what it last said about it in
// the session's log.
type memory struct {
	mu      sync.Mutex
	client  *Client
	account string // the address and account the client is for
	asked   time.Time
	ready   bool
	said    string
	// hinted is what the log was told the CROWler does not keep
	hinted map[string]bool
}

// newAPIClient returns the HTTP client a CROWler's API is asked with. The
// API is at the address the configuration names, a service of the
// operator's own that is often on an internal network, as it is beside the
// engine in the Compose stack. So it is not one of a session's clients:
// those fetch what collected data names, and refuse internal addresses. It
// has no time limit of its own (each request has its context's) and follows
// no redirect: the API answers for itself.
func newAPIClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			MaxResponseHeaderBytes: amassnet.MaxResponseHeaders,
			DialContext:            amassnet.NewDialContext(15 * time.Second),
			MaxIdleConnsPerHost:    maxLanes,
			IdleConnTimeout:        90 * time.Second,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  2 * time.Minute,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// NewCROWler returns the CROWler plugin.
func NewCROWler() et.Plugin {
	p := &plugin{name: pluginName, source: &et.Source{Name: pluginName, Confidence: 90}, http: newAPIClient(),
		sessions: map[string]*memory{}}
	for i := range p.lanes {
		p.lanes[i] = support.NewBackgroundLane(pluginName, laneBudget)
	}
	return p
}

func (p *plugin) Name() string { return p.name }

// CredentialFields are the account the CROWler's API is asked as.
func (p *plugin) CredentialFields() []string { return []string{"username", "password"} }

// Start names the plugin as the crawler the built-in one hands sites to. It
// registers no handler of its own: the built-in crawler's Service handler
// decides, site by site, and a Service->Crawler transformation with active:
// false turns both off.
func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)
	crawl.SetHeavier(p)
	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() {
	crawl.SetHeavier(nil)
	p.log.Info("Plugin stopped")
}

// remember returns what the plugin remembers of the session.
func (p *plugin) remember(sess et.Session) *memory {
	p.mu.Lock()
	defer p.mu.Unlock()

	id := sess.ID().String()
	m := p.sessions[id]
	if m == nil {
		m = &memory{}
		p.sessions[id] = m
		context.AfterFunc(sess.Ctx(), func() {
			p.mu.Lock()
			delete(p.sessions, id)
			p.mu.Unlock()
		})
	}
	return m
}

// say writes what became of the session's CROWler to its log, once for each
// thing said in a row. The caller holds the memory's lock.
func (p *plugin) say(sess et.Session, m *memory, msg string, attrs ...any) {
	if m.said == msg {
		return
	}
	m.said = msg
	attrs = append(attrs, slog.Group("plugin", "name", p.name, "handler", p.name+"-Handler"))
	sess.Log().Info(msg, attrs...)
}

// hint says in the session's log, once a session for each, what the
// session's CROWler does not keep of the pages it reads, and so what is not
// stored of them (each is a setting of the CROWler's own, or its to give),
// and the first value of a web object that was of a type that is not read.
func (p *plugin) hint(sess et.Session, k keeps) {
	var msg string
	switch {
	case k.objects == 0:
		msg = "the CROWler gives no web objects for the pages it reads (its " + pathObjects + " route), so the " +
			"pages are stored with their titles and links only"
	case k.html == 0:
		msg = "the CROWler gives no page's HTML (its crawler.collect_html setting), so the pages it reads are " +
			"stored with their titles and links only"
	case k.logs == 0:
		msg = "the CROWler gives no network log of the browser (its crawler.collect_events setting), so the " +
			"answer each page came with is not known, and the pages it reads are stored with their titles " +
			"and links only"
	case k.statuses == 0:
		msg = "the CROWler gives no status for a page's answer, so the pages it reads are stored without " +
			"their answers (status and headers)"
	}
	msgs := []string{msg}
	if k.odd > 0 {
		msgs = append(msgs, "a web object of the CROWler's holds a value of another type than is read, which is "+
			"left out: "+k.oddValue)
	}

	m := p.remember(sess)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hinted == nil {
		m.hinted = map[string]bool{}
	}
	for _, msg := range msgs {
		if msg == "" || m.hinted[msg] {
			continue
		}
		m.hinted[msg] = true
		sess.Log().Info(msg, slog.Group("plugin", "name", p.name, "handler", p.name+"-Handler"))
	}
}

// account returns the account the session's configuration gives for the
// CROWler: the data source credentials CROWler username and password.
func account(cfg *config.Config) (string, string) {
	ds := cfg.GetDataSourceConfig(pluginName)
	if ds == nil {
		return "", ""
	}
	for _, cr := range ds.Creds {
		if cr != nil && strings.TrimSpace(cr.Username) != "" && cr.Password != "" {
			return strings.TrimSpace(cr.Username), cr.Password
		}
	}
	return "", ""
}

// Ready reports whether the session's configuration names a CROWler
// (options.crowler) with its account and the CROWler answered as ready when
// last asked, at most readyFor ago. The session's log says why not, once.
func (p *plugin) Ready(e *et.Event) bool {
	_, ok := p.ready(e)
	return ok
}

func (p *plugin) ready(e *et.Event) (*Client, bool) {
	sess := e.Session
	set := sess.Config().CROWler
	if set == nil || set.Off || !sess.Config().Active {
		return nil, false
	}

	// one asks a session's CROWler at a time; the others wait for its answer
	m := p.remember(sess)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !set.Usable() {
		p.say(sess, m, "the CROWler is not used: options.crowler cannot be used, so the built-in crawler crawls",
			"problem", set.Problem)
		return nil, false
	}
	// a browser loads all that a page names, each part a request of its own
	if o := sess.Config().Options; o[config.ProbeRateOption] != nil || o[config.ProbeHeadersOption] != nil {
		p.say(sess, m, "the CROWler is not used: its browser would not keep to options.probe_rate or send "+
			"options.probe_headers, so the built-in crawler crawls")
		return nil, false
	}
	user, pass := account(sess.Config())
	if user == "" {
		p.say(sess, m, "the CROWler is not used: its account is not stored (amass secrets set CROWler username, "+
			"amass secrets set CROWler password), so the built-in crawler crawls")
		return nil, false
	}

	if key := set.URL + "\x00" + user; m.client == nil || m.account != key {
		m.client, m.account, m.asked = NewClient(set.URL, user, pass, p.http), key, time.Time{}
	}
	if time.Since(m.asked) < readyFor {
		return m.client, m.ready
	}
	ctx, cancel := context.WithTimeout(sess.Ctx(), readyTimeout)
	defer cancel()
	err := m.client.Ready(ctx)
	m.asked, m.ready = time.Now(), err == nil
	if err != nil {
		p.say(sess, m, "the CROWler is not used: it is not ready, so the built-in crawler crawls", "url", set.URL,
			"error", err.Error())
		return m.client, false
	}
	p.say(sess, m, "the CROWler is ready: it crawls the sites of the live web hosts in scope", "url", set.URL)
	return m.client, true
}

// Take hands host's site to the session's CROWler, at once unless the
// session caps the sites it keeps there, and reports whether it did: not
// when the CROWler is not ready. A site the CROWler crawled within
// its TTL (the Service->File transformation's) is taken and left as it is.
func (p *plugin) Take(e *et.Event, site string, back func(why string)) bool {
	client, ok := p.ready(e)
	if !ok {
		return false
	}
	sess := e.Session
	host := strings.ToLower(site)
	// the event's own web service remembers that the CROWler crawled it
	own := support.WebHost(e) == host
	if since, err := support.TTLStartTime(sess.Config(), string(oam.Service), string(oam.File), p.name); own &&
		err == nil && support.AssetMonitoredWithinTTL(sess, e.Entity, p.source, since) {
		return true
	}

	set := sess.Config().CROWler
	j := &job{p: p, e: e, client: client, host: host, wait: set.CROWlerWait(), back: back, own: own}
	if n := set.CROWlerSites(); n > 0 {
		// a cap on the sites the CROWler holds of the session at once
		lane := p.lanes[p.next.Add(1)%uint64(n)]
		lane.Enqueue(sess, j.host, p.name, j.host, j.run)
		return true
	}
	// The CROWler queues the sites it is given and crawls them as it has
	// room, so each is handed over at once.
	support.BackgroundGo(sess, pluginName+"|"+j.host, laneBudget, j.run)
	return true
}
