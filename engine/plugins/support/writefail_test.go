// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
)

// A failed write is counted by kind and the first of each kind is logged;
// errors that differ only in the values they name are one kind.
func TestWriteFailedCountsAndLogsOnce(t *testing.T) {
	sess := plugintest.NewSession(t)
	var out bytes.Buffer
	sess.SetLog(slog.New(slog.NewJSONHandler(&out, nil)))

	WriteFailed(sess, "asset", nil)
	for i := range 3 {
		WriteFailed(sess, "asset", fmt.Errorf("index row size %d exceeds the maximum 2704 for index \"idx_%d\"", 2800+i, i))
	}
	WriteFailed(sess, "relation", fmt.Errorf("writing the edge: %w", context.DeadlineExceeded))
	WriteFailed(sess, "relation", errors.New("the relation is not allowed"))

	got := sess.Stats().WriteFailures()
	for _, want := range []struct {
		kind string
		n    int
	}{
		{"asset: index row size N exceeds the maximum N for index", 3},
		{"relation: timed out", 1},
		{"relation: the relation is not allowed", 1},
	} {
		if got[want.kind] != want.n {
			t.Errorf("%q failed %d times, want %d (all: %v)", want.kind, got[want.kind], want.n, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("failures = %v, want 3 kinds", got)
	}
	if n := strings.Count(out.String(), `"msg":"database write failed"`); n != 3 {
		t.Errorf("%d warnings logged, want one for each of the 3 kinds: %s", n, out.String())
	}
}
