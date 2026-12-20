// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// inline does an archive's work at once, so a test sees its results when
// check returns.
type inline struct{}

func (inline) Enqueue(sess et.Session, _, _, _ string, work func(context.Context)) {
	work(sess.Ctx())
}

// nameListing switches an archive's listing on, as a policy does by naming its
// transformation.
func nameListing(t *testing.T, sess *plugintest.Session, plugin string) {
	t.Helper()
	tr := &config.Transformation{}
	if err := tr.Split("FQDN->" + plugin); err != nil {
		t.Fatal(err)
	}
	sess.Config().Transformations["FQDN->"+plugin] = tr
}

// An archive is asked about a domain once in a run, whether or not it
// answers.
func TestArchiveIsAskedOnceInARun(t *testing.T) {
	sess := plugintest.NewSession(t)
	e := &et.Event{Session: sess, Entity: sess.Asset(t, &oamdns.FQDN{Name: "owasp.org"})}

	for _, answers := range []bool{true, false} {
		calls := 0
		enqueue(inline{}, e, "Wayback", func(context.Context, *et.Event) bool {
			calls++
			return answers
		})
		if calls != 1 {
			t.Errorf("an archive that answers %v was asked %d times", answers, calls)
		}
	}
}

// The listings are opt-in: FQDN->ALL does not switch one on, and the
// archive's own transformation does.
func TestArchiveListingsAreOptIn(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	for _, plugin := range []string{"Wayback", "CommonCrawl"} {
		if listed(sess, plugin) {
			t.Errorf("%s is listed under FQDN->ALL alone", plugin)
		}
		nameListing(t, sess, plugin)
		if !listed(sess, plugin) {
			t.Errorf("%s is not listed when the policy names it", plugin)
		}
	}
}
