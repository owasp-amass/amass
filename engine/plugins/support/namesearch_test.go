// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// lineSource answers with one name a line; a last line of "+" says there is
// another page.
func lineSource(fields []string, pages int) NameSource {
	return NameSource{
		Name:        "TestNames",
		Credentials: fields,
		Pages:       pages,
		Request: func(domain string, cred *config.Credentials, page int) *amasshttp.Request {
			if len(fields) > 0 && cred.Apikey == "" {
				return nil
			}
			return &amasshttp.Request{URL: "https://names.example.net/" + domain + "/" + strconv.Itoa(page) + "/key" + cred.Apikey}
		},
		Parse: func(_, body string) ([]string, bool, error) {
			rest, more := strings.CutSuffix(body, "\n+")
			return strings.Split(rest, "\n"), more, nil
		},
	}
}

func askNameSource(t *testing.T, src NameSource, creds map[string]*config.Credentials,
	replies map[string]string) (found, asked []string) {
	t.Helper()

	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	sess.Config().DataSrcConfigs = &config.DataSourceConfig{Datasources: []*config.DataSource{
		{Name: "TestNames", Creds: creds}}}
	web := sess.Web()
	for path, body := range replies {
		status := http.StatusOK
		switch body {
		case "refused":
			status = http.StatusForbidden
		case "unknown":
			status = http.StatusNotFound
		}
		web.Reply("GET names.example.net/example.com/"+path, status, body)
	}

	disp := &plugintest.Dispatcher{}
	e := &et.Event{Session: sess, Dispatcher: disp, Meta: &FQDNMeta{SLDInScope: true},
		Entity: sess.Asset(t, &oamdns.FQDN{Name: "example.com"})}
	// asked again, it finds the domain done
	for range 2 {
		if err := newNameSearch(src).check(e); err != nil {
			t.Fatal(err)
		}
	}
	found = disp.Names()
	slices.Sort(found)
	for _, r := range web.Requests() {
		asked = append(asked, strings.TrimPrefix(r, "GET names.example.net/example.com/"))
	}
	return found, asked
}

func TestNameSearch(t *testing.T) {
	keyed := []string{"apikey"}
	for _, tt := range []struct {
		name         string
		fields       []string
		pages        int
		creds        map[string]*config.Credentials
		replies      map[string]string
		found, asked []string
	}{
		{"names are cleaned and those out of scope left out", nil, 0, nil,
			map[string]string{"1/key": "*.WWW.example.com\nhttps://app.example.com:8443/login\nwww.example.org\n198.51.100.4\napp.example.com"},
			[]string{"app.example.com", "www.example.com"}, []string{"1/key"}},
		{"no key, no question", keyed, 0, map[string]*config.Credentials{"a": {Username: "u"}}, nil, nil, nil},
		{"pages to the last", nil, 9, nil,
			map[string]string{"1/key": "a.example.com\n+", "2/key": "b.example.com"},
			[]string{"a.example.com", "b.example.com"}, []string{"1/key", "2/key"}},
		{"pages to the limit", nil, 2, nil,
			map[string]string{"1/key": "a.example.com\n+", "2/key": "b.example.com\n+"},
			[]string{"a.example.com", "b.example.com"}, []string{"1/key", "2/key"}},
		{"the next account when one is refused", keyed, 0,
			map[string]*config.Credentials{"a": {Apikey: "A"}, "b": {Apikey: "B"}},
			map[string]string{"1/keyA": "refused", "1/keyB": "a.example.com"},
			[]string{"a.example.com"}, []string{"1/keyA", "1/keyB"}},
		{"a domain the source does not know", keyed, 0,
			map[string]*config.Credentials{"a": {Apikey: "A"}, "b": {Apikey: "B"}},
			map[string]string{"1/keyA": "unknown"}, nil, []string{"1/keyA"}},
		{"a configured key where none is needed", nil, 0, map[string]*config.Credentials{"a": {Apikey: "A"}},
			map[string]string{"1/keyA": "a.example.com"}, []string{"a.example.com"}, []string{"1/keyA"}},
	} {
		found, asked := askNameSource(t, lineSource(tt.fields, tt.pages), tt.creds, tt.replies)
		if !slices.Equal(found, tt.found) || !slices.Equal(asked, tt.asked) {
			t.Errorf("%s: found %q, want %q; asked %q, want %q", tt.name, found, tt.found, asked, tt.asked)
		}
	}
}
