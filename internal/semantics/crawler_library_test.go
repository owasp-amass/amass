// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import "testing"

// A library property holds a key and a version and nothing else, and reads
// back as what was written.
func TestLibraryValue(t *testing.T) {
	for _, tc := range []struct{ key, version, want string }{
		{"jquery", "3.6.0", "jquery 3.6.0"},
		{" Bootstrap ", " 4.6.2 ", "bootstrap 4.6.2"},
		{"angularjs", "1.8.3", "angularjs 1.8.3"},
		{"ckeditor", "4.22.1", "ckeditor 4.22.1"},
		{"acme2.x-1_y", "2.0.0-rc.1", "acme2.x-1_y 2.0.0-rc.1"},
		{"jquery", "7", "jquery 7"},
		{"jquery", "", ""},
		{"jquery", "latest", ""},
		{"jquery", "v3.6.0", ""},
		{"jquery", "3.6.0 -ajax", ""},
		{"jquery", "1.2.3.4.5", "jquery 1.2.3.4.5"},
		{"jquery", "1.2.3,4", ""},
		{"jquery", "1.0000000000000000000000000000000000000000", ""},
		{"", "3.6.0", ""},
		{"two words", "3.6.0", ""},
		{"9lives", "1.0", ""},
		{"<script>", "1.0", ""},
	} {
		got, ok := LibraryValue(tc.key, tc.version)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("LibraryValue(%q, %q) = %q %v, want %q", tc.key, tc.version, got, ok, tc.want)
			continue
		}
		if !ok {
			continue
		}
		key, version, back := ParseLibrary(got)
		if again, _ := LibraryValue(key, version); !back || again != got {
			t.Errorf("ParseLibrary(%q) = %q %q %v", got, key, version, back)
		}
	}
	for _, value := range []string{"", "jquery", "jquery ", " 3.6.0", "JQuery 3.6.0", "jquery  3.6.0", "jquery 3.6.0 x",
		"jquery latest"} {
		if key, version, ok := ParseLibrary(value); ok {
			t.Errorf("ParseLibrary(%q) = %q %q, want it refused", value, key, version)
		}
	}
}
