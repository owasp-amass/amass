// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import "io"

// ChangeSchema is the version of the change record. It changes when a
// field is renamed, removed or changes its meaning; a new field does not
// change it.
const ChangeSchema = "amass.change/1"

// What a change is, and what it is a change of.
const (
	// ChangeNew is an asset or a relation first stored since the time
	// asked about; ChangeQuiet one not seen again since, though its
	// subject was; ChangeAnswer a crawled page that answers differently.
	ChangeNew    = "new"
	ChangeQuiet  = "quiet"
	ChangeAnswer = "answer_changed"

	ObjectAsset    = "asset"
	ObjectRelation = "relation"
	ObjectPage     = "page"
)

// Change is one thing that changed in what a subject controls.
type Change struct {
	Schema string `json:"schema"`
	// Time is when the record was made (RFC 3339, UTC), and Since the
	// start of the time it compares with.
	Time        string `json:"time"`
	Subject     string `json:"subject"`
	SubjectType string `json:"subject_type"`
	Since       string `json:"since"`
	// Change is new, quiet or answer_changed; Object is asset, relation
	// or page.
	Change string `json:"change"`
	Object string `json:"object"`
	// Type is the asset's type, or what the relation is for (its purpose,
	// or its label when it has none).
	Type string `json:"type,omitempty"`
	// Asset is the asset, the relation's source or the page's URL.
	Asset   string `json:"asset"`
	AssetID string `json:"asset_id,omitempty"`
	// Relation is the relation's label, and To its target.
	Relation string `json:"relation,omitempty"`
	To       string `json:"to,omitempty"`
	ToType   string `json:"to_type,omitempty"`
	ToID     string `json:"to_id,omitempty"`
	// FirstStored and LastSeen are the stored times the change is read
	// from (RFC 3339, UTC); a page's FirstStored is its new answer's.
	FirstStored string `json:"first_stored,omitempty"`
	LastSeen    string `json:"last_seen,omitempty"`
	// ComparedWith names the collection run a quiet asset or relation was
	// not seen by, when one that covered the subject is recorded.
	ComparedWith string `json:"compared_with,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// changeColumns are the CSV columns, in order. A new field is added at the
// end, so a reader of the earlier columns still reads them.
var changeColumns = []string{"schema", "time", "subject", "subject_type", "since", "change", "object", "type",
	"asset", "asset_id", "relation", "to", "to_type", "to_id", "first_stored", "last_seen", "compared_with",
	"detail"}

// ChangeColumns are the CSV columns of changes, in order.
func ChangeColumns() []string { return append([]string{}, changeColumns...) }

func (c Change) name() string      { return "change" }
func (c Change) stamp() string     { return c.Time }
func (c Change) columns() []string { return changeColumns }

func (c Change) row() []string {
	return []string{c.Schema, c.Time, c.Subject, c.SubjectType, c.Since, c.Change, c.Object, c.Type, c.Asset,
		c.AssetID, c.Relation, c.To, c.ToType, c.ToID, c.FirstStored, c.LastSeen, c.ComparedWith, c.Detail}
}

// WriteChanges writes the changes in the format: one JSON object a line
// (jsonl), or CSV with a header row.
func WriteChanges(w io.Writer, format string, changes []Change) error {
	return Write(w, format, changeColumns, Records(changes))
}
