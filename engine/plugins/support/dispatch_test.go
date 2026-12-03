// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
)

// The asset a finding leads to carries the source that found it, as the
// relation does, and an asset two sources find carries both. The asset the
// finding starts from is not what was found, and is not tagged.
func TestProcessAssetsWithSourceTagsTheAssetFound(t *testing.T) {
	sess := plugintest.NewSession(t)
	srcA := &et.Source{Name: "SourceA", Confidence: 90}
	srcB := &et.Source{Name: "SourceB", Confidence: 80}

	from := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	to := sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"})
	e := &et.Event{Session: sess, Entity: from, Dispatcher: &plugintest.Dispatcher{}}
	findings := []*Finding{{From: from, FromName: "example.com", To: to, ToName: "www.example.com",
		Rel: &general.SimpleRelation{Name: "node"}}}
	ProcessAssetsWithSource(e, findings, srcA, "A", "A-Handler")
	ProcessAssetsWithSource(e, findings, srcB, "B", "B-Handler")

	ctx := context.Background()
	for _, src := range []*et.Source{srcA, srcB} {
		if tags, err := sess.DB().FindEntityTags(ctx, to, time.Time{}, src.Name); err != nil || len(tags) == 0 {
			t.Errorf("the asset found does not carry %s: %v", src.Name, err)
		}
		if tags, _ := sess.DB().FindEntityTags(ctx, from, time.Time{}, src.Name); len(tags) != 0 {
			t.Errorf("the asset the finding starts from carries %s", src.Name)
		}
	}
}
