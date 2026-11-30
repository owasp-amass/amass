// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package documents

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	dbt "github.com/owasp-amass/asset-db/types"
)

// A person the text lists beside an address whose mailbox spells the name is
// stored with that address and the phone on its line; a shared mailbox names
// no one.
func TestContactLeads(t *testing.T) {
	text := "Registrar Jordan Avery, javery@example.com, +1 202 555 0111. Help desk: helpdesk@example.com"
	f := newFixture(t, http.StatusOK, ooxmlDoc(t, "", "Microsoft Office Word", "16.0000", "", text))
	raw := "https://www.example.com/staff/contacts.docx"
	if err := f.d.check(f.event(t, raw)); err != nil {
		t.Fatal(err)
	}
	fent := f.file(t, raw)
	if fent == nil {
		t.Fatal("no File stored")
	}

	var pent *dbt.Entity
	edges, _ := f.sess.DB().OutgoingEdges(context.Background(), fent, time.Time{}, "contains")
	for _, edge := range edges {
		if ent, err := f.sess.DB().FindEntityById(context.Background(), edge.ToEntity.ID); err == nil &&
			ent.Asset.Key() == "Jordan Avery" {
			pent = ent
		}
	}
	if pent == nil {
		t.Fatalf("contains %v, no Jordan Avery", neighbors(t, f, fent, "contains"))
	}

	if ids := neighbors(t, f, pent, "id"); !slices.Equal(ids, []string{"email:javery@example.com"}) {
		t.Errorf("the person's id %v", ids)
	}
	if phones := neighbors(t, f, pent, "phone"); len(phones) != 1 {
		t.Errorf("the person's phones %v", phones)
	}
	if !slices.Contains(f.disp.Names(), "Jordan Avery") {
		t.Errorf("the person was not dispatched: %v", f.disp.Names())
	}
}

// An author the metadata names is tied to the address in the text whose
// mailbox spells the name, and not to another address.
func TestAuthorMailboxes(t *testing.T) {
	text := "Questions about this form go to the office at office@example.com or javery@example.com."
	f := newFixture(t, http.StatusOK, ooxmlDoc(t, "Jordan Avery", "Microsoft Office Word", "16.0000", "", text))
	raw := "https://www.example.com/forms/request.docx"
	if err := f.d.check(f.event(t, raw)); err != nil {
		t.Fatal(err)
	}
	fent := f.file(t, raw)
	if fent == nil {
		t.Fatal("no File stored")
	}

	var pent *dbt.Entity
	edges, _ := f.sess.DB().OutgoingEdges(context.Background(), fent, time.Time{}, "author")
	for _, edge := range edges {
		if ent, err := f.sess.DB().FindEntityById(context.Background(), edge.ToEntity.ID); err == nil &&
			ent.Asset.Key() == "Jordan Avery" {
			pent = ent
		}
	}
	if pent == nil {
		t.Fatalf("author %v, no Jordan Avery", neighbors(t, f, fent, "author"))
	}
	if ids := neighbors(t, f, pent, "id"); !slices.Equal(ids, []string{"email:javery@example.com"}) {
		t.Errorf("the author's id %v", ids)
	}
}

func TestSpelledName(t *testing.T) {
	for _, c := range []struct{ line, box, want string }{
		{"Registrar Jordan Avery, 315-555-0100", "javery", "Jordan Avery"},
		{"Contact: Dr. Jane Q. Doe", "jdoe", "Jane Q. Doe"},
		{"JOHN SMITH", "john.smith", "JOHN SMITH"},
		{"Office of the Registrar", "registrar", ""},
		{"jsmith@example.com", "jsmith", ""},
	} {
		if got := spelledName(c.line, c.box); got != c.want {
			t.Errorf("spelledName(%q, %q) = %q, want %q", c.line, c.box, got, c.want)
		}
	}
}
