// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// ExportChanges gives the report's changes as the records amass export
// writes: one for each changed asset and relation the report kept
// (WithEveryChange) and one for each crawled page that answers
// differently. People and their mail addresses are counted, never named:
// the changes of them, and of relations that reach them, are one record
// for each kind of change and group, saying how many.
func (r ChangesReport) ExportChanges(at time.Time) []export.Change {
	base := export.Change{Schema: export.ChangeSchema, Time: stampOf(at), Subject: graph.AssetLabel(r.Root),
		SubjectType: r.Root.Type, Since: stampOf(r.Since)}
	run := ""
	if r.Run != nil {
		run = strings.TrimSpace(r.Run.Tool + " " + r.Run.ExternalID)
		if run == "" {
			run = r.Run.ID
		}
	}

	var out []export.Change
	counted := map[[2]string]int{}
	var order [][2]string
	for _, c := range r.All {
		if namesAPerson(c.Asset) || namesAPerson(c.To) {
			key := [2]string{c.Kind, c.Key}
			if counted[key] == 0 {
				order = append(order, key)
			}
			counted[key]++
			continue
		}
		out = append(out, changeRecord(base, c, run))
	}
	for _, key := range order {
		rec := changeRecord(base, Change{Kind: key[0], Key: key[1]}, run)
		rec.Detail = fmt.Sprintf("%d of people or their mail addresses: counted, never named", counted[key])
		out = append(out, rec)
	}

	for _, a := range r.Answers {
		rec := base
		rec.Change, rec.Object, rec.Asset = export.ChangeAnswer, export.ObjectPage, a.URL
		rec.FirstStored, rec.Detail = stampOf(a.At), answerDetail(a)
		out = append(out, rec)
	}
	return out
}

// changeRecord is the record of one change; a change with no asset stands
// for those counted and not named.
func changeRecord(base export.Change, c Change, run string) export.Change {
	rec := base
	rec.Change, rec.Object = export.ChangeNew, export.ObjectAsset
	if c.Kind == ChangeQuietAssets || c.Kind == ChangeQuietRelations {
		rec.Change, rec.ComparedWith = export.ChangeQuiet, run
	}
	if c.Kind == ChangeNewRelations || c.Kind == ChangeQuietRelations {
		rec.Object = export.ObjectRelation
	}
	rec.Type = c.Key
	if c.Asset.ID == "" && c.Asset.Type == "" {
		return rec
	}
	rec.Asset, rec.AssetID = graph.AssetLabel(c.Asset), c.Asset.ID
	rec.FirstStored, rec.LastSeen = stampOf(c.FirstStored), stampOf(c.LastSeen)
	if rec.Object == export.ObjectRelation {
		rec.Relation, rec.To, rec.ToType, rec.ToID = c.Label, graph.AssetLabel(c.To), c.To.Type, c.To.ID
	}
	return rec
}

// namesAPerson reports whether naming the asset names a person: a person,
// or a mail address.
func namesAPerson(a graph.Asset) bool {
	switch a.Type {
	case "Person":
		return true
	case "Identifier":
		return strings.EqualFold(graph.ContentString(a, "id_type"), "email") ||
			strings.Contains(graph.AssetLabel(a), "@")
	}
	return false
}

// answerDetail says how a page's answer changed, in a line.
func answerDetail(a AnswerChange) string {
	var parts []string
	if a.Status != "" {
		parts = append(parts, "status "+a.Status)
	}
	if len(a.Lost) > 0 {
		parts = append(parts, "lost "+strings.Join(a.Lost, ", "))
	}
	if len(a.Gained) > 0 {
		parts = append(parts, "gained "+strings.Join(a.Gained, ", "))
	}
	if a.SoftwareBefore != nil || a.SoftwareAfter != nil {
		parts = append(parts, "software "+listOrNone(a.SoftwareBefore)+" -> "+listOrNone(a.SoftwareAfter))
	}
	return strings.Join(parts, "; ")
}

// stampOf is a time as records give it (RFC 3339, UTC), or nothing for no
// time.
func stampOf(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
