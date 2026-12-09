// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package propublica

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// Schedule R of Form 990 lists a nonprofit's related organizations: the
// entities it wholly owns that the IRS disregards as separate (Part I), and
// its related tax-exempt organizations (Part II), partnerships (Part III) and
// corporations and trusts (Part IV), each with its EIN and the entity that
// directly controls it. The collector finds the organization's e-filed
// returns on its Nonprofit Explorer page and reads the Schedule R of the
// newest one the GivingTuesday 990 data lake holds (the IRS's own XML, by
// object ID; Nonprofit Explorer's own download sits behind a security check),
// and stores the control it states as subsidiary
// relations: the filer --subsidiary--> an entity it disregards, or one whose
// controlling entity is the filer or that it marks as a controlled entity, and
// the named controlling entity --subsidiary--> any other. A related
// organization that no one controls, such as the filer's own parent or a
// sister organization, has no control to state and is only logged.

// objectIDRe finds the object IDs of a nonprofit's e-filed returns on its
// Nonprofit Explorer page, newest first, in its links to their XML.
var objectIDRe = regexp.MustCompile(`download-xml\?object_id=(\d{12,24})`)

// maxReturns is how many of the newest returns are tried, for one the data
// lake does not hold yet.
const maxReturns = 3

// maxReturnBytes bounds one return's XML read.
const maxReturnBytes = 16 << 20

// relatedOrg is one organization Schedule R lists: its name and EIN, the
// entity that directly controls it (empty for none), whether the filer marks
// it a controlled entity, and the part that lists it.
type relatedOrg struct {
	Name, EIN, Controller string
	Controlled            bool
	Part                  string
}

// latestObjectIDs returns the object IDs of the newest e-filed returns a
// Nonprofit Explorer organization page links to, newest first, each once.
func latestObjectIDs(page string, n int) []string {
	var out []string
	for _, m := range objectIDRe.FindAllStringSubmatch(page, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
		if len(out) == n {
			break
		}
	}
	return out
}

// scheduleR reads the related organizations from a return's XML. The IRS
// e-file schema's element names are matched without their namespace.
func scheduleR(data []byte) []relatedOrg {
	parts := map[string]string{
		"IdDisregardedEntitiesGrp":       "disregarded entity",
		"IdRelatedTaxExemptOrgGrp":       "related tax-exempt organization",
		"IdRelatedOrgTxblPartnershipGrp": "related partnership",
		"IdRelatedOrgTxblCorpTrGrp":      "related corporation or trust",
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var out []relatedOrg
	var cur *relatedOrg
	var path []string
	for {
		tok, err := dec.Token()
		if err != nil {
			// the end of the return, or XML it cannot read past
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			if part, ok := parts[t.Name.Local]; ok {
				cur = &relatedOrg{Part: part}
			}
		case xml.EndElement:
			if _, ok := parts[t.Name.Local]; ok && cur != nil {
				if cur.Name != "" {
					out = append(out, *cur)
				}
				cur = nil
			}
			if len(path) > 0 {
				path = path[:len(path)-1]
			}
		case xml.CharData:
			if cur == nil || len(path) < 2 {
				continue
			}
			v := strings.TrimSpace(string(t))
			leaf, parent := path[len(path)-1], path[len(path)-2]
			switch {
			case v == "":
			case leaf == "BusinessNameLine1Txt" && (parent == "DisregardedEntityName" || parent == "RelatedOrganizationName"):
				cur.Name = v
			case leaf == "BusinessNameLine1Txt" && parent == "DirectControllingEntityName":
				cur.Controller = v
			case leaf == "EIN" && cur.EIN == "":
				cur.EIN = v
			case leaf == "ControlledOrganizationInd":
				cur.Controlled = strings.EqualFold(v, "X") || strings.EqualFold(v, "true") || v == "1"
			}
		}
	}
	return out
}

// storeScheduleR reads the Schedule R of the organization's newest e-filed
// return and stores the control it states.
func (h *filings) storeScheduleR(e *et.Event, orgent *dbt.Entity, ein string) {
	logged := slog.Group("plugin", "name", h.plugin.name, "handler", h.name)
	page, err := h.get(e, h.plugin.site+"/organizations/"+url.PathEscape(ein))
	if err != nil {
		e.Session.Log().Info("Nonprofit Explorer page lookup failed", "ein", ein, "error", err.Error(), logged)
		return
	}
	var objectID string
	var data []byte
	for _, id := range latestObjectIDs(page, maxReturns) {
		d, err := h.getLarge(e, h.plugin.returns+url.PathEscape(id)+"_public.xml")
		if err != nil {
			e.Session.Log().Info("Form 990 return lookup failed", "ein", ein, "object_id", id,
				"error", err.Error(), logged)
			continue
		}
		objectID, data = id, d
		break
	}
	if data == nil {
		return
	}

	filer := orgent.Asset.(*oamorg.Organization).Name
	related := scheduleR(data)
	rows := map[string]relatedOrg{}
	for _, r := range related {
		rows[semantics.OrgNameKey(r.Name)] = r
	}
	byName := map[string]*dbt.Entity{}
	own := normEIN(ein)
	for _, r := range related {
		if own != "" && normEIN(r.EIN) == own {
			continue
		}
		parent := h.controller(e, orgent, filer, r, rows, byName)
		if parent == nil {
			e.Session.Log().Info("Schedule R names a related organization no one controls", "org", filer,
				"related", r.Name, "part", r.Part, logged)
			continue
		}
		child := h.relatedEntity(e, r)
		if child == nil || child.ID == parent.ID {
			continue
		}
		byName[semantics.OrgNameKey(r.Name)] = child

		ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
		_, err := support.Relate(ctx, e.Session, parent, &oamgen.SimpleRelation{Name: "subsidiary"}, child,
			h.plugin.source)
		cancel()
		if err != nil {
			continue
		}
		e.Session.Log().Info("Schedule R relationship stored", "org", filer, "related", r.Name, "part", r.Part,
			"controller", parent.Asset.(*oamorg.Organization).Name, "object_id", objectID, logged)
		org.DispatchOrg(e, child)
		if parent.ID != orgent.ID {
			org.DispatchOrg(e, parent)
		}
	}
}

// controller returns the organization that controls a related organization:
// the filer for an entity it disregards, for one it marks a controlled
// entity and for one whose controlling entity it is; another organization
// the schedule names as the controlling entity; or nil when none does.
func (h *filings) controller(e *et.Event, orgent *dbt.Entity, filer string, r relatedOrg,
	rows map[string]relatedOrg, byName map[string]*dbt.Entity) *dbt.Entity {
	c := strings.TrimSpace(r.Controller)
	switch {
	case r.Part == "disregarded entity", r.Controlled && (c == "" || isNA(c)):
		return orgent
	case c == "" || isNA(c):
		return nil
	}
	// an organization the schedule listed before it, such as the filer's
	// foundation controlling a corporation, or the filer itself
	if ent, ok := byName[semantics.OrgNameKey(c)]; ok {
		return ent
	}
	if exact, _ := semantics.OrgNameMatch(filer, c); exact {
		return orgent
	}
	// one the schedule lists in a row of its own, with its EIN
	var ent *dbt.Entity
	if row, ok := rows[semantics.OrgNameKey(c)]; ok {
		ent = h.relatedEntity(e, row)
	} else if o, err := org.CreateOrgAsset(e.Session, nil, nil, &oamorg.Organization{Name: c},
		h.plugin.source); err == nil {
		ent = o
	}
	if ent != nil {
		byName[semantics.OrgNameKey(c)] = ent
	}
	return ent
}

// relatedEntity returns the organization a Schedule R row names, the one
// already recorded with its EIN when there is one, with its EIN.
func (h *filings) relatedEntity(e *et.Event, r relatedOrg) *dbt.Entity {
	ein := normEIN(r.EIN)
	if ein != "" {
		if ent, err := org.FindOrgByIdentifier(e.Session, EINIdentifier, ein, h.plugin.source); err == nil && ent != nil {
			return ent
		}
	}
	ent, err := org.CreateOrgAsset(e.Session, nil, nil, &oamorg.Organization{Name: r.Name}, h.plugin.source)
	if err != nil || ent == nil {
		return nil
	}
	if ein != "" {
		_, _ = org.CreateOrgIdentifier(e.Session, ent, EINIdentifier, ein, h.plugin.source)
	}
	return ent
}

// normEIN writes an EIN as Nonprofit Explorer does, NN-NNNNNNN, from its
// digits (a number that lost its leading zeros gets them back), or "" for
// what is no EIN.
func normEIN(s string) string {
	d := digitsOnly(s)
	if len(d) == 0 || len(d) > 9 {
		return ""
	}
	d = strings.Repeat("0", 9-len(d)) + d
	return d[:2] + "-" + d[2:]
}

// getLarge returns the body of a 200 answer of up to maxReturnBytes.
func (h *filings) getLarge(e *et.Event, u string) ([]byte, error) {
	_ = support.WaitLimit(e.Session.Ctx(), h.plugin.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{URL: u,
		MaxBytes: maxReturnBytes})
	switch {
	case err != nil:
		return nil, err
	case resp == nil:
		return nil, errors.New("no answer")
	case resp.StatusCode != 200:
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return []byte(resp.Body), nil
}

// isNA reports whether a controlling entity's name says there is none.
func isNA(s string) bool {
	switch strings.ToUpper(strings.Trim(s, " .")) {
	case "N/A", "NA", "NONE":
		return true
	}
	return false
}

func digitsOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}
