// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// Each handler gets every record at its level, with the logger's groups and
// attributes.
func TestTee(t *testing.T) {
	var a, b bytes.Buffer
	l := Tee(slog.NewTextHandler(&a, nil), slog.NewJSONHandler(&b, &slog.HandlerOptions{Level: slog.LevelWarn}))
	l = l.WithGroup("plugin").With("name", "HTTP-Probes")

	l.Info("probe timed out", "target", "www.example.com:443")
	l.Warn("data source refusing requests")

	if !strings.Contains(a.String(), "plugin.name=HTTP-Probes") || !strings.Contains(a.String(), "probe timed out") ||
		!strings.Contains(a.String(), "data source refusing requests") {
		t.Errorf("first handler: %s", a.String())
	}
	if strings.Contains(b.String(), "probe timed out") || !strings.Contains(b.String(), `"plugin":{"name":"HTTP-Probes"}`) {
		t.Errorf("second handler: %s", b.String())
	}
}
