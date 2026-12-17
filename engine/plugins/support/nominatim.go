// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
	afmt "github.com/owasp-amass/amass/v5/internal/afmt"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"golang.org/x/time/rate"
)

// The paces of the Nominatim servers, shared by every collector that asks
// one: OpenStreetMap's own server allows an application one request a
// second, whichever of its parts asks; a server of the user's own is asked up
// to ten times a second.
var (
	nominatimPublic = rate.NewLimiter(rate.Every(time.Second), 1)
	nominatimOwn    = rate.NewLimiter(rate.Every(100*time.Millisecond), 1)
)

// NominatimLimiters returns the shared paces of OpenStreetMap's own
// Nominatim server and of a server of the user's own.
func NominatimLimiters() (public, own *rate.Limiter) { return nominatimPublic, nominatimOwn }

// nominatimAgent names the collector, as Nominatim's usage policy asks.
var nominatimAgent = amasshttp.Header{"User-Agent": {"OWASP-Amass/" + strings.TrimPrefix(afmt.Version, "v") +
	" (https://github.com/owasp-amass/amass)"}}

// NominatimGet asks the Nominatim server the session's configuration names
// (options.nominatim_url, OpenStreetMap's own by default) for path with the
// query q, paced by public for OpenStreetMap's server and by own for the
// user's, and returns the answer's body.
func NominatimGet(ctx context.Context, e *et.Event, path string, q url.Values, public, own *rate.Limiter) (string,
	error) {
	server := e.Session.Config().NominatimURL()
	lim := own
	if server == config.DefaultNominatimURL {
		lim = public
	}
	_ = WaitLimit(e.Session.Ctx(), lim)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL:    server + path + "?" + q.Encode(),
		Header: nominatimAgent,
	})
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	return resp.Body, nil
}
