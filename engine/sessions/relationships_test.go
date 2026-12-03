// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// labeled stands in for an Open Asset Model relation.
type labeled string

func (l labeled) Label() string { return string(l) }

// A session's relationship lines reach its client and are counted by
// relation; the engine's log gets them only when the variable says so, and
// gets every other line either way.
func TestRelationshipLinesAreCountedAndLeftOutOfTheEngineLog(t *testing.T) {
	for _, keep := range []string{"", "true"} {
		t.Setenv(relationshipsEnv, keep)

		var client, engine bytes.Buffer
		h, counts := newRelationshipHandler(slog.NewTextHandler(&engine, nil))
		log := slog.New(newTeeHandler(slog.NewTextHandler(&client, nil), h)).With("session", "s1")

		log.Info(relationshipMessage, "from", "example.com", "relation", "dns_record", "to", "192.0.2.1")
		log.Info(relationshipMessage, "from", "example.com", "relation", labeled("node"), "to", "www.example.com")
		log.Info(relationshipMessage, "from", "example.com", "relation", labeled("node"), "to", "api.example.com")
		log.Info("site crawled", "host", "www.example.com")

		if n := strings.Count(client.String(), relationshipMessage); n != 3 {
			t.Errorf("%q: the client received %d relationship lines, want 3", keep, n)
		}
		want := 0
		if keep == "true" {
			want = 3
		}
		if n := strings.Count(engine.String(), relationshipMessage); n != want {
			t.Errorf("%q: the engine's log holds %d relationship lines, want %d", keep, n, want)
		}
		if !strings.Contains(engine.String(), "site crawled") || !strings.Contains(engine.String(), "session=s1") {
			t.Errorf("%q: another line did not reach the engine's log whole: %s", keep, engine.String())
		}

		engine.Reset()
		counts.log(log)
		out := engine.String()
		for _, part := range []string{"relationships discovered", "total=3", "by_relation.dns_record=1",
			"by_relation.node=2"} {
			if !strings.Contains(out, part) {
				t.Errorf("%q: the closing line lacks %q: %s", keep, part, out)
			}
		}
	}
}

// A session with no engine log is still counted, and one that logged no
// relationship writes no closing line.
func TestRelationshipCountsWithoutAnEngineLog(t *testing.T) {
	var client bytes.Buffer
	h, counts := newRelationshipHandler(nil)
	log := slog.New(newTeeHandler(slog.NewTextHandler(&client, nil), h))

	counts.log(log)
	if client.Len() != 0 {
		t.Errorf("a closing line without relationships: %s", client.String())
	}

	log.Info(relationshipMessage, "relation", "contains")
	log.Info(relationshipMessage)
	client.Reset()
	counts.log(log)
	if out := client.String(); !strings.Contains(out, "total=2") || !strings.Contains(out, "by_relation.contains=1") ||
		!strings.Contains(out, "by_relation.unnamed=1") {
		t.Errorf("closing line = %s", out)
	}
}
