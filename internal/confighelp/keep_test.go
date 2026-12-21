// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package confighelp

import (
	"strings"
	"testing"
)

// Only the values at the paths named are kept, nested as in the file; a
// path the file lacks is left out.
func TestKeep(t *testing.T) {
	const content = `scope:
  domains:
    - acme.example
options:
  resolvers:
    - 192.0.2.53
  export:
    splunk:
      url: https://splunk.acme.example:8088
    elastic:
      url: https://elastic.acme.example:9200
`
	got, err := Keep(content, []string{"options.export.splunk", "options.missing"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "splunk:") || !strings.Contains(got, "splunk.acme.example") ||
		strings.Contains(got, "elastic") || strings.Contains(got, "resolvers") || strings.Contains(got, "scope") {
		t.Errorf("kept:\n%s", got)
	}
	if got, _ := Keep(content, []string{"scope", "options.resolvers"}); !strings.Contains(got, "acme.example") ||
		!strings.Contains(got, "192.0.2.53") || strings.Contains(got, "export") {
		t.Errorf("two paths kept:\n%s", got)
	}
	if got, err := Keep(content, []string{"nothing"}); err != nil || got != "" {
		t.Errorf("a path the file lacks: %q %v", got, err)
	}
}
