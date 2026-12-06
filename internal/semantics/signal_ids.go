// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"encoding/json"
	"sync"
)

// signalIDs are the IDs of the signal catalog (signals.json), for a reader
// that needs a signal's name and nothing of what it means: the
// configuration, which names signals in options.evidence_age.days.
var signalIDs = sync.OnceValue(func() map[string]bool {
	var f struct {
		Signals []struct {
			ID string `json:"id"`
		} `json:"signals"`
	}
	if err := json.Unmarshal(File("signals.json"), &f); err != nil {
		panic("semantics: signals.json: " + err.Error())
	}

	out := make(map[string]bool, len(f.Signals))
	for _, s := range f.Signals {
		out[s.ID] = true
	}
	return out
})

// IsSignalID reports whether the signal catalog has a signal with the ID.
func IsSignalID(id string) bool { return signalIDs()[id] }
