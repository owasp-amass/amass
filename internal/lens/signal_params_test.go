// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"encoding/json"
	"strings"
	"testing"
)

// A parameter is checked against the matcher it is given to: a key no
// matcher takes fails to decode, one another matcher takes is refused, and
// a missing required one is reported.
func TestSignalParamsBelongToTheirMatcher(t *testing.T) {
	decode := func(raw string) (OwnershipSignal, error) {
		var s OwnershipSignal
		err := json.Unmarshal([]byte(raw), &s)
		return s, err
	}

	if _, err := decode(`{"id":"x","matcher":"txt_token","params":{"txt_prefix":["v="]}}`); err == nil {
		t.Error("a misspelled parameter decoded")
	}

	for _, c := range []struct{ raw, want string }{
		{`{"id":"x","matcher":"txt_token","params":{"txt_prefixes":["v="],"hub":{"limit":5}}}`, ""},
		{`{"id":"x","matcher":"txt_token","params":{"txt_prefixes":["v="],"min_servers":2}}`,
			`does not take the parameter "min_servers"`},
		{`{"id":"x","matcher":"http_redirect","params":{"headers":["Location"],"hub":{"limit":5}}}`,
			`does not take the parameter "hub"`},
		{`{"id":"x","matcher":"shared_mx","params":{"hub":{"limit":5}}}`, ""},
		{`{"id":"x","matcher":"txt_token"}`, "txt_prefixes required"},
		{`{"id":"x","matcher":"abbreviation","params":{"min_length":2}}`, "min_length must be at least 3"},
		{`{"id":"x","matcher":"spf_range","params":{"labels":["a"]}}`, `does not take the parameter "labels"`},
	} {
		raw, want := c.raw, c.want
		s, err := decode(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		err = validParams(s)
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: %v", raw, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: got %v, want %q", raw, err, want)
		}
	}

	// every shipped catalog passes
	for _, signals := range [][]OwnershipSignal{OwnershipSignals(), HorizontalSignals(), InfrastructureSignals(),
		DuplicateSignals()} {
		for _, s := range signals {
			if err := validParams(s); err != nil {
				t.Error(err)
			}
		}
	}
}
