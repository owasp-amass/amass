// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
)

// A run admits by itself, and asks the model about, no more than
// options.expansion allows; each session counts its own.
func TestRunBudget(t *testing.T) {
	sess := plugintest.NewSession(t)
	two, one := 2, 1
	sess.Config().Expansion = &config.ExpansionSettings{Admissions: &two, ModelDecisions: &one}
	h := NewHorizontals().(*horizPlugin)

	for i := range 2 {
		if !h.mayAdmit(sess) {
			t.Fatalf("admission %d refused under the limit", i+1)
		}
		h.admittedOne(sess)
	}
	if h.mayAdmit(sess) {
		t.Error("a third admission was allowed past admissions: 2")
	}

	if !h.mayAsk(sess) {
		t.Fatal("the first model decision was refused")
	}
	h.askedOne(sess)
	if h.mayAsk(sess) {
		t.Error("a second model decision was allowed past model_decisions: 1")
	}

	other := plugintest.NewSession(t)
	if !h.mayAdmit(other) || !h.mayAsk(other) {
		t.Error("another session's counts were shared")
	}

	// without options.expansion nothing is limited
	free := plugintest.NewSession(t)
	for range 200 {
		h.admittedOne(free)
		h.askedOne(free)
	}
	if !h.mayAdmit(free) || !h.mayAsk(free) {
		t.Error("a run without options.expansion was limited")
	}
}
