// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	"github.com/owasp-amass/open-asset-model/general"
)

func TestExposureChecks(t *testing.T) {
	sess, _, e := webEvent(t, "www.example.com")
	web := sess.Web()
	web.Reply("GET www.example.com/.git/HEAD", http.StatusOK, "ref: refs/heads/main\n")
	// a site that answers every path with its home page is not exposed
	web.Reply("GET www.example.com/.env", http.StatusOK, "<!DOCTYPE html><html><body>Home</body></html>")

	x := NewExposureChecks().(*exposureChecks)
	x.log, x.catalog = quiet, semantics.ExposureChecksCatalog()

	// off by default: nothing is asked for
	if err := x.check(e); err != nil {
		t.Fatal(err)
	}
	if got := web.Requests(); len(got) != 0 {
		t.Fatalf("the checks ran while off: %v", got)
	}

	sess.Config().Options = map[string]interface{}{config.ExposureChecksOption: true}
	if err := x.check(e); err != nil {
		t.Fatal(err)
	}
	if n := len(web.Requests()); n != len(x.catalog.Checks) {
		t.Errorf("%d requests, want one per check (%d)", n, len(x.catalog.Checks))
	}

	ent := hostFile(t, sess, "https://www.example.com/.git/HEAD")
	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, semantics.ExposureProperty)
	if err != nil || len(tags) != 1 {
		t.Fatalf("exposure tags = %v, %v", tags, err)
	}
	if p, ok := tags[0].Property.(*general.SimpleProperty); !ok || p.PropertyValue != "git_repository" {
		t.Errorf("exposure = %+v", tags[0].Property)
	}
	if ents, _ := sess.DB().FindEntitiesByContent(context.Background(), "URL", time.Time{}, 0,
		map[string]any{"url": "https://www.example.com/.env"}); len(ents) != 0 {
		t.Error("a catch-all page was stored as an exposed .env")
	}
}
