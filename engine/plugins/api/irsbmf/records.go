// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package irsbmf

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	orgsupport "github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// EINIdentifier is the Identifier type of a US Employer Identification
// Number: the one the ProPublica collector stores, so both name the same
// Identifier.
const EINIdentifier = "EIN"

// record is what is kept of one organization in the file.
type record struct {
	EIN, Name, Street, City string
}

// readFile reads a state's file into its organizations by five-digit ZIP
// code. The columns are found by their names in the header.
func readFile(r io.Reader) (map[string][]record, error) {
	cr := csv.NewReader(r)
	cr.ReuseRecord = true
	cr.FieldsPerRecord = -1

	header, err := cr.Read()
	if err != nil {
		return nil, err
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToUpper(strings.TrimSpace(h))] = i
	}
	for _, need := range []string{"EIN", "NAME", "STREET", "CITY", "ZIP"} {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("the file has no %s column", need)
		}
	}
	field := func(row []string, name string) string {
		if i := col[name]; i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}

	out := map[string][]record{}
	for {
		row, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var perr *csv.ParseError
			if errors.As(err, &perr) {
				continue
			}
			return nil, err
		}

		zip := zip5(field(row, "ZIP"))
		ein := field(row, "EIN")
		if zip == "" || len(ein) != 9 {
			continue
		}
		out[zip] = append(out[zip], record{
			EIN: ein, Name: field(row, "NAME"), Street: field(row, "STREET"), City: field(row, "CITY"),
		})
	}
	return out, nil
}

// formatEIN writes an EIN as the IRS does, 12-3456789.
func formatEIN(ein string) string {
	return ein[:2] + "-" + ein[2:]
}

// store records an organization registered at the address: tied to it
// through a ContactRecord, with its EIN and as a nonprofit in the US.
func (p *plugin) store(e *et.Event, state string, rec record) {
	if rec.Name == "" {
		return
	}

	ein := formatEIN(rec.EIN)
	at := p.base + "eo_" + state + ".csv#ein=" + rec.EIN
	orgent := orgsupport.OrgAtAddress(e, e.Entity,
		&oamorg.Organization{Name: rec.Name, LegalName: rec.Name, Jurisdiction: "US", NonProfit: true}, at, p.source)
	if orgent == nil {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	ident, err := support.CreateAsset(ctx, e.Session, &oamgen.Identifier{
		UniqueID: EINIdentifier + ":" + ein, ID: ein, Type: EINIdentifier,
	}, p.source)
	if err == nil && ident != nil {
		_, _ = support.Relate(ctx, e.Session, orgent, &oamgen.SimpleRelation{Name: "id"}, ident, p.source)
	}
	support.OrgEvidenceStored(e.Session, orgent)

	orgsupport.DispatchOrg(e, orgent)
	e.Session.Log().Info("exempt organization registered at the street address", "org", rec.Name, "ein", ein,
		slog.Group("plugin", "name", p.name))
}
