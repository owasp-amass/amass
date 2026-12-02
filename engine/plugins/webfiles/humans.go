// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"bufio"
	"context"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
)

// humans records a host's humans.txt team credits on the file's
// ContactRecord: the email addresses and links it gives, and the names in its
// TEAM and THANKS sections, each decided as a name first (a person is stored
// as one; an uncertain name is kept for review).
type humans struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	catalog semantics.HumansFiles
}

// NewHumans returns the plugin that reads humans.txt.
func NewHumans() et.Plugin {
	return &humans{
		name:   "Humans-Txt",
		source: &et.Source{Name: "Humans-Txt", Confidence: 70},
	}
}

func (h *humans) Name() string { return h.name }

func (h *humans) Start(r et.Registry) error {
	h.log = r.Log().WithGroup("plugin").With("name", h.name)
	h.catalog = semantics.WebFilesCatalog().Humans

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       h,
		Name:         h.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.URL), string(oam.ContactRecord), string(oam.Person), string(oam.Identifier)},
		EventType:    oam.Service,
		Callback:     h.check,
	}); err != nil {
		return err
	}

	h.log.Info("Plugin started")
	return nil
}

func (h *humans) Stop() { h.log.Info("Plugin stopped") }

func (h *humans) check(e *et.Event) error {
	host, err := support.WebHostToCheck(e, oam.ContactRecord, h.source, h.name)
	if err != nil || host == "" {
		return err
	}
	ck := support.NewWebCheck(e, h.source)
	defer ck.Done()

	raw := "https://" + host + h.catalog.Path
	body, err := support.ProbeBody(e, host, raw, h.catalog.MaxBytes)
	ck.Saw(err)
	if err != nil {
		return nil
	}
	f := parseHumans(string(body), h.catalog.MaxPeople)
	if len(f.names) == 0 && len(f.contacts) == 0 {
		return nil
	}
	h.store(e, host, raw, f)
	return nil
}

// store records the file's URL, joined to its host, and what it credits as
// the file's ContactRecord.
func (h *humans) store(e *et.Event, host, raw string, f humansFile) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	sess := e.Session

	ent := support.StoreHostFile(ctx, sess, raw, host, h.source)
	if ent == nil {
		return
	}
	cr := support.LinkContactRecord(ctx, sess, ent, "contact", raw, h.source)
	if cr == nil {
		return
	}
	for _, c := range f.contacts {
		support.LinkContactValue(ctx, sess, cr, c, h.source)
	}
	for _, n := range f.names {
		kind, why, p := support.NameKind(sess, n, nil, f.emails())
		switch kind {
		case semantics.NameKindPerson:
			support.LinkContactPerson(e, cr, p, h.source)
		case semantics.NameKindUncertain:
			support.KeepUncertainName(ctx, sess, cr, "person", n, why, h.source)
		}
	}
}

// humansFile is what a humans.txt credits: names, and contact values (email
// addresses and http(s) links).
type humansFile struct {
	names    []string
	contacts []string
}

func (f humansFile) emails() []string {
	var out []string
	for _, c := range f.contacts {
		if strings.Contains(c, "@") && !strings.Contains(c, "://") {
			out = append(out, c)
		}
	}
	return out
}

// humansFields are the field names of a humans.txt credit that give
// something other than a person's name (humanstxt.org); the others give a
// role and the name of who holds it ("Developer: Jane Doe").
var humansFields = []string{"site", "website", "web", "url", "twitter", "x", "github", "gitlab", "linkedin",
	"mastodon", "bluesky", "instagram", "facebook", "contact", "email", "e-mail", "mail", "location", "from",
	"city", "country", "language", "languages", "doctype", "standards", "components", "software", "ide",
	"last update", "updated", "tools", "frameworks", "built with"}

var (
	humansSection = regexp.MustCompile(`^/\*\s*([A-Za-z ]+?)\s*\*/`)
	humansEmail   = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	humansName    = regexp.MustCompile(`^\p{Lu}[\p{L}'.\-]*(\s+\p{L}[\p{L}'.\-]*){1,3}$`)
)

// parseHumans reads a humans.txt (humanstxt.org): sections headed /* TEAM */,
// /* THANKS */ and /* SITE */, and "field: value" lines. In the TEAM and
// THANKS sections a field that is not a known one names a role, and its value
// a name; a value that reads as two to four capitalized words is kept, up to
// maxNames. Email addresses anywhere, and http(s) links in the TEAM and
// THANKS sections, are kept as contacts, up to maxNames of them too.
func parseHumans(body string, maxNames int) humansFile {
	var f humansFile
	section := ""
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if m := humansSection.FindStringSubmatch(line); m != nil {
			section = strings.ToUpper(strings.TrimSpace(m[1]))
			continue
		}
		for _, addr := range humansEmail.FindAllString(line, -1) {
			if addr = strings.ToLower(addr); len(f.contacts) < maxNames && !slices.Contains(f.contacts, addr) {
				f.contacts = append(f.contacts, addr)
			}
		}
		if section != "TEAM" && section != "THANKS" {
			continue
		}

		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		field = strings.ToLower(strings.TrimSpace(field))
		value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), "."))
		switch {
		case strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") ||
			strings.HasPrefix(value, "//"):
			if field == "http" || field == "https" {
				// "Site: https://..." splits at the scheme's colon
				break
			}
			if len(f.contacts) < maxNames && !slices.Contains(f.contacts, value) {
				f.contacts = append(f.contacts, value)
			}
		case slices.Contains(humansFields, field):
		case humansName.MatchString(value) && len(f.names) < maxNames && !slices.Contains(f.names, value):
			f.names = append(f.names, value)
		}
	}
	return f
}
