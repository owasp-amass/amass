// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"strings"
	"testing"
)

// query_stats is an operator's tool; a store that keeps no statistics says
// so rather than answering empty.
func TestQueryStatsTool(t *testing.T) {
	fx := newOperatorFixture(t)
	if reader := toolNames(t, connect(t, fx.url, readerToken, nil)); reader[ToolQueryStats] {
		t.Errorf("a read-only client is offered %s", ToolQueryStats)
	}
	cs := connect(t, fx.url, operatorToken, nil)
	if !toolNames(t, cs)[ToolQueryStats] {
		t.Fatalf("operators are not offered %s", ToolQueryStats)
	}
	text, isErr := call(t, cs, ToolQueryStats, map[string]any{})
	if !isErr || !strings.Contains(text, "only Postgres") {
		t.Errorf("query_stats without statistics = %v %s", isErr, text)
	}
}
