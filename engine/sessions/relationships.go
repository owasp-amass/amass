// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"sync"
)

// relationshipMessage is the line a plugin logs for each relationship it
// stores. The enum client shows these lines as they come, and they are most
// of what a session logs.
const relationshipMessage = "relationship discovered"

// relationshipsEnv names the environment variable that keeps those lines in
// the engine's own log when it is true. They are left out of it otherwise:
// the relationships are in the Asset Database, and a log kept for long is
// mostly these lines. A session's client receives them either way.
const relationshipsEnv = "AMASS_LOG_RELATIONSHIPS"

// keepRelationships reports whether the engine's log keeps the lines.
func keepRelationships() bool {
	keep, err := strconv.ParseBool(os.Getenv(relationshipsEnv))
	return err == nil && keep
}

// relationshipCounts counts a session's relationship lines by relation.
type relationshipCounts struct {
	mu      sync.Mutex
	byLabel map[string]int
}

func (c *relationshipCounts) add(label string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.byLabel == nil {
		c.byLabel = map[string]int{}
	}
	c.byLabel[label]++
}

// log writes the counts in one line, the relations in order of their names,
// and nothing when the session logged no relationship.
func (c *relationshipCounts) log(l *slog.Logger) {
	if c == nil || l == nil {
		return
	}

	c.mu.Lock()
	labels := make([]string, 0, len(c.byLabel))
	for label := range c.byLabel {
		labels = append(labels, label)
	}
	sort.Strings(labels)

	var total int
	by := make([]any, 0, 2*len(labels))
	for _, label := range labels {
		total += c.byLabel[label]
		by = append(by, label, c.byLabel[label])
	}
	c.mu.Unlock()

	if total > 0 {
		l.Info("relationships discovered", "total", total, slog.Group("by_relation", by...))
	}
}

// relationshipHandler stands in front of the engine's log in a session's
// tee. It counts each relationship line by its relation and, unless keep is
// set, does not pass the line on; every other record goes through.
type relationshipHandler struct {
	slog.Handler
	keep   bool
	counts *relationshipCounts
}

// newRelationshipHandler returns the handler for a session's share of the
// engine's log, which may be nil (a session without an engine log is still
// counted), and the counts it fills.
func newRelationshipHandler(engineLog slog.Handler) (slog.Handler, *relationshipCounts) {
	if engineLog == nil {
		engineLog = slog.DiscardHandler
	}

	counts := &relationshipCounts{}
	return relationshipHandler{Handler: engineLog, keep: keepRelationships(), counts: counts}, counts
}

// Enabled is true for a relationship line whatever the engine's log takes,
// so that the line is counted.
func (h relationshipHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= slog.LevelInfo || h.Handler.Enabled(ctx, level)
}

func (h relationshipHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == relationshipMessage {
		h.counts.add(relationLabel(r))
		if !h.keep {
			return nil
		}
	}
	if !h.Handler.Enabled(ctx, r.Level) {
		return nil
	}
	return h.Handler.Handle(ctx, r)
}

func (h relationshipHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return relationshipHandler{Handler: h.Handler.WithAttrs(attrs), keep: h.keep, counts: h.counts}
}

func (h relationshipHandler) WithGroup(name string) slog.Handler {
	return relationshipHandler{Handler: h.Handler.WithGroup(name), keep: h.keep, counts: h.counts}
}

// relationLabel returns the label of the relation a relationship line
// names in its "relation" attribute: the text itself, or the label of an
// Open Asset Model relation.
func relationLabel(r slog.Record) string {
	label := "unnamed"
	r.Attrs(func(a slog.Attr) bool {
		if a.Key != "relation" {
			return true
		}

		v := a.Value.Resolve()
		switch rel := v.Any().(type) {
		case interface{ Label() string }:
			label = rel.Label()
		case string:
			label = rel
		default:
			label = fmt.Sprint(rel)
		}
		return false
	})
	if label == "" {
		label = "unnamed"
	}
	return label
}
