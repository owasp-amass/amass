// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"log/slog"
	"net/http"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// handlers is a registry that keeps the handlers registered with it.
type handlers struct {
	et.Registry
	all []*et.Handler
}

func (h *handlers) Log() *slog.Logger { return slog.New(slog.DiscardHandler) }

func (h *handlers) RegisterHandler(one *et.Handler) error {
	h.all = append(h.all, one)
	return nil
}

func TestNameSourcesReadTheirAnswers(t *testing.T) {
	for _, tt := range []struct {
		plugin        et.Plugin
		cred          *config.Credentials
		request, body string
	}{
		{NewAlienVault(), &config.Credentials{Apikey: "k"}, "GET otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns",
			`{"count":2,"passive_dns":[{"address":"198.51.100.4","hostname":"vpn.example.com","record_type":"A"},
			  {"address":"198.51.100.5","hostname":"www.example.org","record_type":"A"}]}`},
		{NewWhoisXMLAPI(), &config.Credentials{Apikey: "k"}, "GET subdomains.whoisxmlapi.com/api/v1",
			`{"search":"example.com","result":{"count":1,"records":[
			  {"domain":"vpn.example.com","firstSeen":1666646400,"lastSeen":1766646400}]}}`},
	} {
		sess := plugintest.NewSession(t)
		sess.TTL(60)
		sess.Scope().AddDomain("example.com")
		if tt.cred != nil {
			sess.Config().DataSrcConfigs = &config.DataSourceConfig{Datasources: []*config.DataSource{
				{Name: tt.plugin.Name(), Creds: map[string]*config.Credentials{"a": tt.cred}}}}
		}
		sess.Web().Reply(tt.request, http.StatusOK, tt.body)

		reg := &handlers{}
		if err := tt.plugin.Start(reg); err != nil {
			t.Fatal(err)
		}
		disp := &plugintest.Dispatcher{}
		e := &et.Event{Session: sess, Dispatcher: disp, Meta: &support.FQDNMeta{SLDInScope: true},
			Entity: sess.Asset(t, &oamdns.FQDN{Name: "example.com"})}
		for _, h := range reg.all {
			if err := h.Callback(e); err != nil {
				t.Fatal(err)
			}
		}
		if got := disp.Names(); !slices.Equal(got, []string{"vpn.example.com"}) {
			t.Errorf("%s: names = %q; requests %q", tt.plugin.Name(), got, sess.Web().Requests())
		}
	}
}
