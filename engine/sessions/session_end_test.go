// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// A session's closing line says why it ended and how long it ran; the first
// reason recorded stands.
func TestSessionEndLine(t *testing.T) {
	var buf bytes.Buffer
	s := &Session{id: uuid.New(), start: time.Now().Add(-90 * time.Second), stats: new(et.SessionStats),
		log: slog.New(slog.NewTextHandler(&buf, nil))}

	s.noteEnd(endNoWorkLeft)
	s.noteEnd(endByClient)
	s.logEnd()

	out := buf.String()
	for _, want := range []string{`msg="Session ended"`, `reason="` + endNoWorkLeft + `"`, "ran=1m30s", "finished=false",
		"work_items_total=0"} {
		if !strings.Contains(out, want) {
			t.Errorf("the closing line lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, endByClient) || strings.Count(out, "\n") != 1 {
		t.Errorf("want one line with the first reason:\n%s", out)
	}

	// a session that ends before anything said why
	buf.Reset()
	other := &Session{id: uuid.New(), start: time.Now(), log: slog.New(slog.NewTextHandler(&buf, nil))}
	other.logEnd()
	if !strings.Contains(buf.String(), `reason="not recorded"`) {
		t.Errorf("no reason: %s", buf.String())
	}
	(&Session{}).logEnd() // no log: nothing to write to
}
