// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package secrets

import "testing"

// One credential comes from the set named in the store, then from the
// environment, and from no other set.
func TestValue(t *testing.T) {
	store := Open(&FakeDB{}, newKey(t))
	if err := store.Put("export", "Splunk", "apikey", "stored", "test"); err != nil {
		t.Fatal(err)
	}
	if err := store.Put("", "Elastic", "apikey", "shared", "test"); err != nil {
		t.Fatal(err)
	}
	environ := []string{"AMASS_SECRET_SPLUNK_APIKEY=from-env", "AMASS_SECRET_SENTINEL_SECRET=env-secret"}

	for _, c := range []struct{ source, field, value, from string }{
		{"splunk", "apikey", "stored", "export"},
		{"Sentinel", "secret", "env-secret", FromEnvironment},
		{"Elastic", "apikey", "", ""},
		{"Splunk", "secret", "", ""},
	} {
		v, from, err := Value(store, environ, "export", c.source, c.field)
		if err != nil || v != c.value || from != c.from {
			t.Errorf("%s %s = %q from %q, %v", c.source, c.field, v, from, err)
		}
	}
	if v, from, err := Value(nil, environ, "export", "Splunk", "apikey"); err != nil || v != "from-env" ||
		from != FromEnvironment {
		t.Errorf("without a store: %q from %q, %v", v, from, err)
	}
}
