// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package servicenow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/export/ticket"
)

// DefaultTicketTable is the table tickets are kept in unless the
// settings name another.
const DefaultTicketTable = "incident"

// ticketSource is what a ticket's record says it came from.
const ticketSource = "OWASP Amass"

// tableName is what a table's name looks like. It is written into an
// address, so nothing else is taken for one.
var tableName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,79}$`)

// Tickets keeps tickets as records of one table of an instance, by
// default incidents: it finds the record whose correlation ID is a
// ticket's key, creates it when there is none, and adds work notes. It
// never changes a record's state or closes it.
type Tickets struct {
	client *Client
	table  string
}

// Tickets gives the instance as a place tickets are kept, in the table
// named, or incidents when none is.
func (c *Client) Tickets(table string) (*Tickets, error) {
	if table = strings.TrimSpace(table); table == "" {
		table = DefaultTicketTable
	}
	if !tableName.MatchString(table) {
		return nil, fmt.Errorf("servicenow ticket_table is a table's name, such as incident, not %q", table)
	}
	return &Tickets{client: c, table: table}, nil
}

// Label says what the system is called.
func (t *Tickets) Label() string { return "ServiceNow" }

// Find looks for the record whose correlation ID is a ticket's key: its
// ID, the number it is shown by, and whether it is no longer active. No
// record is an empty ID. It only reads.
func (t *Tickets) Find(ctx context.Context, key string) (id, shown string, closed bool, err error) {
	if !strings.HasPrefix(key, ticket.KeyPrefix) || strings.ContainsAny(key, "^=, ") {
		return "", "", false, fmt.Errorf("%q is not a ticket's key", key)
	}
	query := url.Values{"sysparm_query": {"correlation_id=" + key + "^ORDERBYsys_created_on"},
		"sysparm_fields": {"sys_id,number,active"}, "sysparm_limit": {"2"}}
	answer, err := t.client.do(ctx, http.MethodGet, "table/"+t.table, query, nil)
	if err != nil {
		return "", "", false, err
	}
	var found struct {
		Result []map[string]any `json:"result"`
	}
	if err := json.Unmarshal(answer, &found); err != nil {
		return "", "", false, errors.New("servicenow answered a search with what does not read as records")
	}
	if len(found.Result) == 0 {
		return "", "", false, nil
	}
	first := found.Result[0]
	return text(first["sys_id"]), text(first["number"]), strings.EqualFold(text(first["active"]), "false"), nil
}

// Create makes the record of a ticket, with its key as the correlation
// ID, and returns its ID and the number it is shown by.
func (t *Tickets) Create(ctx context.Context, tk ticket.Ticket) (id, shown string, err error) {
	lines := append([]string{}, tk.Paragraphs()...)
	for _, asset := range tk.Listed() {
		lines = append(lines, "- "+asset)
	}
	lines = append(lines, "", tk.Closing())
	record := map[string]string{"short_description": tk.Summary(), "description": strings.Join(lines, "\n"),
		"correlation_id": tk.Key, "correlation_display": ticketSource}
	answer, err := t.client.do(ctx, http.MethodPost, "table/"+t.table, nil, record)
	if err != nil {
		return "", "", err
	}
	var made struct {
		Result map[string]any `json:"result"`
	}
	if json.Unmarshal(answer, &made) != nil || text(made.Result["sys_id"]) == "" {
		return "", "", errors.New("servicenow created a record and did not say which")
	}
	return text(made.Result["sys_id"]), text(made.Result["number"]), nil
}

// Note adds a work note to a record: a line, and under it a list when
// there is one.
func (t *Tickets) Note(ctx context.Context, id, line string, list []string) error {
	if id == "" || strings.ContainsAny(id, "/?# ") {
		return fmt.Errorf("%q is not a record's ID", id)
	}
	lines := []string{line}
	for _, item := range list {
		lines = append(lines, "- "+item)
	}
	_, err := t.client.do(ctx, http.MethodPatch, "table/"+t.table+"/"+id, nil,
		map[string]string{"work_notes": strings.Join(lines, "\n")})
	return err
}
