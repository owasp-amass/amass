// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestDocumentReads(t *testing.T) {
	var none *Config
	if got := none.DocumentReadLimit(); got != DefaultDocumentReads {
		t.Errorf("no configuration reads %d at once, want %d", got, DefaultDocumentReads)
	}

	c := &Config{Options: map[string]interface{}{}}
	if err := c.loadDocumentSettings(c); err != nil || c.DocumentReadLimit() != DefaultDocumentReads {
		t.Errorf("an unset option gave %d (%v), want %d", c.DocumentReadLimit(), err, DefaultDocumentReads)
	}

	for _, n := range []int{1, 10, MaxDocumentReads} {
		c := &Config{Options: map[string]interface{}{DocumentReadsOption: n}}
		if err := c.loadDocumentSettings(c); err != nil {
			t.Errorf("%s %d was refused: %v", DocumentReadsOption, n, err)
		} else if got := c.DocumentReadLimit(); got != n {
			t.Errorf("%s %d reads %d at once", DocumentReadsOption, n, got)
		}
	}

	for _, v := range []interface{}{0, -1, MaxDocumentReads + 1, "six", 2.5} {
		c := &Config{Options: map[string]interface{}{DocumentReadsOption: v}}
		if err := c.loadDocumentSettings(c); err == nil {
			t.Errorf("%s %v should be refused", DocumentReadsOption, v)
		}
	}
}
