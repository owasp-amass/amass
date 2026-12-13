// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package servicenow

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/export/ticket"
)

// desk is a ServiceNow that keeps the records of one table.
type desk struct {
	mu       sync.Mutex
	records  []map[string]string
	requests []string
}

func (d *desk) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	d.requests = append(d.requests, r.Method+" "+r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	const table = "/api/now/table/incident"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == table:
		want := strings.TrimSuffix(strings.TrimPrefix(r.URL.Query().Get("sysparm_query"), "correlation_id="),
			"^ORDERBYsys_created_on")
		found := []map[string]string{}
		for _, rec := range d.records {
			if rec["correlation_id"] == want {
				found = append(found, map[string]string{"sys_id": rec["sys_id"], "number": rec["number"],
					"active": rec["active"]})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": found})
	case r.Method == http.MethodPost && r.URL.Path == table:
		rec := map[string]string{}
		_ = json.Unmarshal(raw, &rec)
		rec["sys_id"], rec["number"], rec["active"] = fmt.Sprintf("id%d", len(d.records)+1),
			fmt.Sprintf("INC001000%d", len(d.records)+1), "true"
		d.records = append(d.records, rec)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": rec})
	case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, table+"/"):
		patch := map[string]string{}
		_ = json.Unmarshal(raw, &patch)
		for _, rec := range d.records {
			if rec["sys_id"] == strings.TrimPrefix(r.URL.Path, table+"/") {
				rec["notes"] += patch["work_notes"] + "\n--\n"
				if len(patch) != 1 {
					rec["notes"] += "MORE THAN A NOTE WAS CHANGED"
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]string{}})
	default:
		http.NotFound(w, r)
	}
}

// A ticket's record is found by its key as the correlation ID, created
// when there is none, and given work notes; its state is never changed.
func TestTickets(t *testing.T) {
	d := &desk{}
	ts := httptest.NewServer(d)
	defer ts.Close()
	c, err := New(ts.URL, Auth{Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	tickets, err := c.Tickets("")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tk := ticket.Ticket{Key: ticket.Key("Organization", "Acme Example", "CVE-2021-23017"), Subject: "Acme Example",
		Rule: "CVE-2021-23017", Vulnerability: "CVE-2021-23017", Title: "Software with a known vulnerability",
		Severity: "high", Fix: "Update the software", Assets: []string{"nginx 1.18.0 on www.acme.example:443"}}

	if id, _, _, err := tickets.Find(ctx, tk.Key); err != nil || id != "" {
		t.Fatalf("a record that is not there: %q, %v", id, err)
	}
	id, shown, err := tickets.Create(ctx, tk)
	if err != nil || id != "id1" || shown != "INC0010001" {
		t.Fatalf("created %q shown as %q, %v", id, shown, err)
	}
	rec := d.records[0]
	if rec["short_description"] != "CVE-2021-23017: Software with a known vulnerability (Acme Example)" ||
		rec["correlation_id"] != tk.Key || rec["correlation_display"] != "OWASP Amass" ||
		!strings.Contains(rec["description"], "Fix: Update the software\nAffected: 1.\n- nginx 1.18.0 on "+
			"www.acme.example:443\n\nAmass adds a comment") {
		t.Errorf("the record: %v", rec)
	}
	found, number, closed, err := tickets.Find(ctx, tk.Key)
	if err != nil || found != "id1" || number != "INC0010001" || closed {
		t.Errorf("the record found: %q %q closed %v, %v", found, number, closed, err)
	}
	rec["active"] = "false"
	if _, _, closed, _ := tickets.Find(ctx, tk.Key); !closed {
		t.Error("a record that is not active is not said to be closed")
	}
	if err := tickets.Note(ctx, id, tk.Changed(), tk.Listed()); err != nil ||
		rec["notes"] != "OWASP Amass: the affected assets changed. Affected: 1.\n- nginx 1.18.0 on www.acme.example:443\n--\n" {
		t.Errorf("the work note: %q, %v", rec["notes"], err)
	}
	for _, req := range d.requests {
		if req != "GET /api/now/table/incident" && req != "POST /api/now/table/incident" &&
			req != "PATCH /api/now/table/incident/id1" {
			t.Errorf("a request tickets do not make: %s", req)
		}
	}
	for name, err := range map[string]error{
		"a key that is a query": func() error { _, _, _, err := tickets.Find(ctx, "amass-1^active=true"); return err }(),
		"a key that is not one": func() error { _, _, _, err := tickets.Find(ctx, "INC0010001"); return err }(),
		"a note on no record":   tickets.Note(ctx, "", "x", nil),
		"a note on a path":      tickets.Note(ctx, "id1/../x", "x", nil),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	if _, err := c.Tickets("incident; drop"); err == nil {
		t.Error("a table that is not a name was accepted")
	}
	if other, err := c.Tickets(" sn_si_incident "); err != nil || other.table != "sn_si_incident" || other.Label() != "ServiceNow" {
		t.Errorf("another table: %v", err)
	}
}
