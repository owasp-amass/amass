// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// matrix records the Matrix homeserver a host's well-known Matrix files
// delegate to (URL --delegate--> FQDN), and dispatches it when it is in
// scope.
type matrix struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	catalog semantics.MatrixFiles
}

// NewMatrix returns the plugin that reads the well-known Matrix files.
func NewMatrix() et.Plugin {
	return &matrix{
		name:   "Matrix-Delegation",
		source: &et.Source{Name: "Matrix-Delegation", Confidence: 90},
	}
}

func (m *matrix) Name() string { return m.name }

func (m *matrix) Start(r et.Registry) error {
	m.log = r.Log().WithGroup("plugin").With("name", m.name)
	m.catalog = semantics.WebFilesCatalog().Matrix

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       m,
		Name:         m.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.URL), string(oam.FQDN)},
		EventType:    oam.Service,
		Callback:     m.check,
	}); err != nil {
		return err
	}

	m.log.Info("Plugin started")
	return nil
}

func (m *matrix) Stop() { m.log.Info("Plugin stopped") }

func (m *matrix) check(e *et.Event) error {
	host, err := support.WebHostToProbe(e, oam.FQDN, m.source, m.name)
	if err != nil || host == "" {
		return err
	}

	for _, p := range []string{m.catalog.ServerPath, m.catalog.ClientPath} {
		raw := "https://" + host + p
		body, err := support.ProbeBody(e, host, raw, m.catalog.MaxBytes)
		if err != nil {
			continue
		}
		if delegate := parseMatrix(body); delegate != "" {
			m.store(e, host, raw, delegate)
		}
	}
	return nil
}

// store records the file's URL, joined to its host, and the homeserver it
// names.
func (m *matrix) store(e *et.Event, host, raw, delegate string) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	ent := support.StoreHostFile(ctx, e.Session, raw, host, m.source)
	if ent == nil {
		return
	}
	fq := support.LinkAsset(ctx, e.Session, ent, "delegate", &oamdns.FQDN{Name: delegate}, m.source)
	if fq != nil && support.HostInScope(e, delegate) {
		support.ProcessFQDNsWithSource(e, []*dbt.Entity{fq}, m.source)
	}
}

// parseMatrix returns the homeserver host a Matrix well-known file names: the
// server file's m.server ("host[:port]") or the client file's
// m.homeserver.base_url. It returns "" for an address or anything else.
func parseMatrix(body []byte) string {
	var f struct {
		Server     string `json:"m.server"`
		Homeserver struct {
			BaseURL string `json:"base_url"`
		} `json:"m.homeserver"`
	}
	if err := json.Unmarshal(body, &f); err != nil {
		return ""
	}

	var host string
	switch {
	case f.Server != "":
		host = strings.TrimSpace(f.Server)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	case f.Homeserver.BaseURL != "":
		u, err := url.Parse(strings.TrimSpace(f.Homeserver.BaseURL))
		if err != nil {
			return ""
		}
		host = u.Hostname()
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || !strings.Contains(host, ".") || net.ParseIP(strings.Trim(host, "[]")) != nil {
		return ""
	}
	return host
}
