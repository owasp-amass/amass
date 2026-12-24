// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"strings"
	"sync"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// SignalWords is a signal in the words a person deciding a proposal reads:
// what was seen, and when it can mislead.
type SignalWords struct {
	Says  string `json:"says"`
	Doubt string `json:"doubt"`
}

var loadSignalWords = sync.OnceValue(func() map[string]SignalWords {
	var f struct {
		License string                 `json:"_license"`
		About   string                 `json:"_about"`
		Signals map[string]SignalWords `json:"signals"`
	}
	if err := graph.DecodeStrict(semantics.File("signal_words.json"), &f); err != nil {
		panic(fmt.Sprintf("signal_words.json: %v", err))
	}
	return f.Signals
})

// WordsOf is what a signal of any catalog says about an organization and
// an asset, by their names.
func WordsOf(id, org, asset string) (SignalWords, bool) {
	w, ok := loadSignalWords()[id]
	if !ok {
		return w, false
	}
	names := strings.NewReplacer("{org}", org, "{asset}", asset)
	return SignalWords{Says: names.Replace(w.Says), Doubt: names.Replace(w.Doubt)}, true
}
