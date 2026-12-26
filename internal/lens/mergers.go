// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// LensMergers asks for leads to a possible merger, which would change an
// organization's attack surface: its aircraft, the airports they newly landed
// at and its merger filings. Each is a stored record for a person to look
// into. The company an airport points to is a guess about the airport: it is
// never an asset, an owned organization or a thing to scan, so it is in no
// fact, and nothing is written.
const LensMergers = "mergers"

var mergersLens = SubjectLens{
	Name:        LensMergers,
	Command:     "mergers",
	Description: "Leads to a possible merger: its aircraft, the airports they newly landed at, and its merger filings",
	Examples: []string{"Are there signs that <organization> may buy a company?",
		"Where have <organization>'s aircraft landed lately?",
		"What merger filings does <organization> have?"},
	Find: func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error) {
		return FindMergers(ctx, g, schema, root, opts.Limits)
	},
}

// StoredAircraft is an aircraft registered to the subject now, by the last
// registry record of it.
type StoredAircraft struct {
	// ID is the registration's Identifier asset.
	ID           string `json:"id"`
	Registration string `json:"registration"`
	Model        string `json:"model,omitempty"`
	Registrant   string `json:"registrant,omitempty"`
	// Since is when it was registered to the subject, when the registry says.
	Since string `json:"since,omitempty"`
	// Months is how many months of its landings count, from First to Last
	// ("2026-10"), and Earlier how many of them are before the recent ones.
	Months  int    `json:"months"`
	Earlier int    `json:"earlier_months"`
	First   string `json:"first,omitempty"`
	Last    string `json:"last,omitempty"`
	// NotCounted is how many stored months are left out as those up to the
	// one Since is in: the aircraft may have flown for a former owner then.
	NotCounted int `json:"months_not_counted,omitempty"`
}

// StoredFiling is a merger filing and the organization it is stored for.
type StoredFiling struct {
	graph.MergerFiling
	Company string `json:"company"`
}

// AirportLandings are the landings of the subject's aircraft at an airport,
// all of them together.
type AirportLandings struct {
	Code     string   `json:"code"`
	Name     string   `json:"name,omitempty"`
	City     string   `json:"city,omitempty"`
	Landings int      `json:"landings"`
	Aircraft []string `json:"aircraft"` // registrations
	Months   []string `json:"months"`
	at       position
}

// AirportVisit is an airport worth a look: landed at in the recent months
// and in none of the earlier ones that count, by an aircraft with enough of
// those to tell.
type AirportVisit struct {
	AirportLandings
	// PointsTo is the one large company the airport points to, if any. It is
	// not part of the subject, and is empty when it is the subject itself.
	PointsTo string `json:"points_to,omitempty"`
	// Reasons say in plain words why the visit is listed.
	Reasons []string `json:"reasons"`
}

// MergersReport is the result of the mergers lens.
type MergersReport struct {
	lensBase
	Aircraft []StoredAircraft `json:"aircraft"`
	// LeftOut is how many other aircraft are stored for the subject that the
	// last registry record does not give to it, or that have none.
	LeftOut int            `json:"aircraft_left_out,omitempty"`
	Filings []StoredFiling `json:"filings"`
	// Recent are the months a visit is recent in, and NoRecord those of them
	// no aircraft has a month of landings that counts for.
	Recent   []string `json:"recent_months"`
	NoRecord []string `json:"recent_without_record,omitempty"`
	// Compared is how many aircraft have enough earlier months to tell an
	// airport that is new to them. TooShort is set when none has: Landings
	// then has every airport, and Visits and Regular are empty.
	Compared int               `json:"aircraft_compared"`
	TooShort bool              `json:"history_too_short,omitempty"`
	Visits   []AirportVisit    `json:"visits,omitempty"`
	Regular  []AirportLandings `json:"regular,omitempty"`
	Landings []AirportLandings `json:"landings,omitempty"`
	// NearOwn is how many airports with no earlier landing were set aside as
	// near one of the subject's own places, and NotJudged how many others only
	// aircraft that are not compared landed at.
	NearOwn   int `json:"near_own_places,omitempty"`
	NotJudged int `json:"airports_not_judged,omitempty"`
	// Notes go with every report that has landings, and TurnOn are the
	// sources that would store what is missing.
	Notes  []string `json:"notes,omitempty"`
	TurnOn []string `json:"turn_on,omitempty"`
}

var mergersJSON = semantics.File("mergers.json")

type mergersRules struct {
	License          string   `json:"_license"`
	About            string   `json:"_about"`
	RecentMonths     int      `json:"recent_months"`
	MinHistoryMonths int      `json:"min_history_months"`
	NearKm           float64  `json:"near_km"`
	RegularAirports  int      `json:"regular_airports"`
	TextRows         int      `json:"text_rows"`
	CIKType          string   `json:"cik_id_type"`
	AircraftSource   string   `json:"aircraft_source"`
	VisitsSource     string   `json:"visits_source"`
	Notes            []string `json:"notes"`
}

var loadMergersRules = sync.OnceValue(func() mergersRules {
	var r mergersRules
	if err := graph.DecodeStrict(mergersJSON, &r); err != nil {
		panic("mergers.json: " + err.Error())
	}
	if r.RecentMonths < 1 || r.MinHistoryMonths < 1 || r.NearKm <= 0 || r.RegularAirports < 1 || r.TextRows < 1 {
		panic("mergers.json: recent_months, min_history_months, near_km, regular_airports and text_rows must be positive")
	}
	if r.CIKType == "" || r.AircraftSource == "" || r.VisitsSource == "" || len(r.Notes) == 0 {
		panic("mergers.json: cik_id_type, aircraft_source, visits_source and notes are required")
	}

	return r
})

// mergersNow is the clock that says which months are closed; tests replace
// it.
var mergersNow = time.Now

// monthLayout is how a stored month is written.
const monthLayout = "2006-01"

// closedMonths are the last n months that are over, the earliest first.
func closedMonths(now time.Time, n int) []string {
	now = now.UTC()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	out := make([]string, 0, n)
	for i := n; i > 0; i-- {
		out = append(out, first.AddDate(0, -i, 0).Format(monthLayout))
	}
	return out
}

// landingTally counts landings by airport code.
type landingTally map[string]*AirportLandings

func (t landingTally) add(registration, month string, v graph.AirportVisits) {
	code := strings.ToUpper(strings.TrimSpace(v.Code))
	if code == "" || v.Arrivals < 1 {
		return
	}
	a := t[code]
	if a == nil {
		a = &AirportLandings{Code: code}
		t[code] = a
	}
	a.Name, a.City = cmp.Or(a.Name, v.Name), cmp.Or(a.City, v.City)
	a.at = cmp.Or(a.at, position{v.Lat, v.Lon})
	a.Landings += v.Arrivals
	graph.AddUnique(&a.Aircraft, registration)
	graph.AddUnique(&a.Months, month)
}

// list is the airports, the most visited first.
func (t landingTally) list() []AirportLandings {
	out := make([]AirportLandings, 0, len(t))
	for _, a := range t {
		slices.Sort(a.Aircraft)
		slices.Sort(a.Months)
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b AirportLandings) int {
		return cmp.Or(cmp.Compare(b.Landings, a.Landings), cmp.Compare(a.Code, b.Code))
	})
	return out
}

// monthsFrom is how many months there are from first up to and without end.
func monthsFrom(first, end string) int {
	a, errA := time.Parse(monthLayout, first)
	b, errB := time.Parse(monthLayout, end)
	if errA != nil || errB != nil {
		return 0
	}
	return 12*(b.Year()-a.Year()) + int(b.Month()) - int(a.Month())
}

// landingRecord is the landings that count, of all the subject's aircraft
// together.
type landingRecord struct {
	recent []string // the recent months
	// all, earlier and lately are the landings of every closed month, of
	// those before the recent ones and of the recent ones.
	all, earlier, lately landingTally
	// months are those that count for any aircraft.
	months map[string]bool
}

// add counts a month of an aircraft that is over and began after the
// aircraft was registered to the subject.
func (l *landingRecord) add(a *StoredAircraft, m graph.VisitMonth) {
	if _, err := time.Parse(monthLayout, m.Month); err != nil || m.Month > l.recent[len(l.recent)-1] {
		return
	}
	if a.Since != "" && m.Month <= a.Since[:len(monthLayout)] {
		a.NotCounted++
		return
	}

	a.Months++
	a.First, a.Last = cmp.Or(a.First, m.Month), m.Month
	part := l.lately
	if m.Month < l.recent[0] {
		a.Earlier++
		part = l.earlier
	}
	l.months[m.Month] = true
	for _, v := range m.Airports {
		l.all.add(a.Registration, m.Month, v)
		part.add(a.Registration, m.Month, v)
	}
}

// FindMergers lists the aircraft registered to a domain's organizations or to
// an organization, the airports they landed at lately and not before, and
// the merger filings of its SEC identifiers. It reads only.
func FindMergers(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (MergersReport, error) {
	g = graph.Cached(g)
	rules := loadMergersRules()
	out := MergersReport{Recent: closedMonths(mergersNow(), rules.RecentMonths)}
	s, err := newOwnerScope(ctx, g, schema, root, limits, LensMergers)
	if err != nil {
		return out, err
	}

	subjects := append([]graph.Asset(nil), s.owners...)
	if root.Type == "Organization" {
		subjects = append(subjects, root)
	}

	l := landingRecord{recent: out.Recent, all: landingTally{}, earlier: landingTally{}, lately: landingTally{},
		months: map[string]bool{}}
	var places []position
	var names []string
	held, seen := map[string]bool{}, map[string]bool{}
	for _, org := range subjects {
		if s.spent() {
			break
		}
		ids, err := s.forwardOfType(org, "Identifier")
		if err != nil {
			return out, err
		}
		known := subjectNames(org, ids)
		names = append(names, known...)
		for _, id := range ids {
			if s.spent() {
				break
			}
			switch graph.ContentString(id, "id_type") {
			case graph.AircraftIdentifier:
				// one sold by an owner of the domain to another hangs off both
				if held[id.ID] {
					continue
				}
				if held[id.ID], err = s.readAircraft(id, known, &out, &l); err != nil {
					return out, err
				}
			case rules.CIKType:
				if seen[id.ID] {
					continue
				}
				seen[id.ID] = true
				if err := s.readFilings(id, org, &out); err != nil {
					return out, err
				}
			}
		}

		own, err := s.ownPlaces(org)
		if err != nil {
			return out, err
		}
		places = append(places, own...)
	}

	out.LeftOut = len(held) - len(out.Aircraft)
	slices.SortFunc(out.Aircraft, func(a, b StoredAircraft) int { return cmp.Compare(a.Registration, b.Registration) })
	slices.SortStableFunc(out.Filings, func(a, b StoredFiling) int { return cmp.Compare(b.Date, a.Date) })
	out.judge(l, names, places, rules)
	out.lensBase = s.base()
	return out, nil
}

// subjectNames are the names an organization is stored under: its name, its
// legal name and those among its identifiers.
func subjectNames(org graph.Asset, ids []graph.Asset) []string {
	out := []string{graph.ContentString(org, "name"), graph.ContentString(org, "legal_name")}
	for _, id := range ids {
		if slices.Contains(nameIdentifiers, strings.ToLower(graph.ContentString(id, "id_type"))) {
			out = append(out, graph.ContentString(id, "id"))
		}
	}
	return slices.DeleteFunc(out, func(n string) bool { return n == "" })
}

// readAircraft adds an aircraft and its landings, and reports true, when it is
// registered to the organization with the names. One it sold stays stored for
// it, and where that lands says nothing of it.
func (s *scope) readAircraft(id graph.Asset, names []string, out *MergersReport, l *landingRecord) (bool, error) {
	s.report.Reads++
	info, held, err := graph.AircraftOf(s.w.ctx, s.w.graph, id.ID, func(registrant string) bool {
		key := semantics.OrgNameKey(registrant)
		return key != "" && slices.ContainsFunc(names, func(n string) bool { return semantics.OrgNameKey(n) == key })
	})
	if err != nil || !held {
		return false, err
	}
	months, err := graph.VisitMonths(s.w.ctx, s.w.graph, id.ID)
	if err != nil {
		return false, err
	}

	a := StoredAircraft{ID: id.ID, Registration: cmp.Or(graph.ContentString(id, "id"), info.Registration),
		Model: info.Model, Registrant: info.Registrant}
	if _, err := time.Parse(time.DateOnly, info.Since); err == nil {
		a.Since = info.Since
	}
	for _, m := range months {
		l.add(&a, m)
	}
	out.Aircraft = append(out.Aircraft, a)
	return true, nil
}

// readFilings adds the merger filings stored on an SEC identifier. A filing
// two companies are part of is stored on both, and listed once.
func (s *scope) readFilings(id, org graph.Asset, out *MergersReport) error {
	s.report.Reads++
	filings, err := graph.MergerFilings(s.w.ctx, s.w.graph, id.ID)
	if err != nil {
		return err
	}
	for _, f := range filings {
		if f.Accession != "" && slices.ContainsFunc(out.Filings, func(x StoredFiling) bool {
			return x.Accession == f.Accession
		}) {
			continue
		}
		out.Filings = append(out.Filings, StoredFiling{MergerFiling: f, Company: graph.AssetLabel(org)})
	}
	return nil
}

// placePositions bounds the positions read of one address.
const placePositions = 20

// ownPlaces are the positions stored for an organization's own places: its
// headquarters and its own addresses.
func (s *scope) ownPlaces(org graph.Asset) ([]position, error) {
	points, err := s.forwardOfType(org, "GeoLocation")
	if err != nil {
		return nil, err
	}
	addresses, err := s.forwardOfType(org, "StreetAddress")
	if err != nil {
		return nil, err
	}
	for _, a := range addresses {
		if s.spent() {
			break
		}
		// only its position is read: many parties can share an address
		s.report.Reads++
		edges, _, err := s.w.bounded.EdgesLimited(s.w.ctx, a.ID, "out", "geolocation", time.Time{}, placePositions)
		if err != nil {
			return nil, err
		}
		for _, e := range edges {
			p, err := s.w.asset(e.ToID)
			if err != nil {
				return nil, err
			}
			points = append(points, p)
		}
	}

	var out []position
	for _, p := range points {
		if at := (position{contentFloat(p, "latitude"), contentFloat(p, "longitude")}); at.known() {
			out = append(out, at)
		}
	}
	return out, nil
}

// position is a latitude and longitude in degrees; both are 0 when it is not
// known.
type position struct{ lat, lon float64 }

func (p position) known() bool { return p != position{} }

// km is the distance to another position in a straight line, in kilometers
// (the haversine formula, on a sphere of the Earth's mean radius).
func (p position) km(q position) float64 {
	const radius = 6371.0
	rad := func(d float64) float64 { return d * math.Pi / 180 }
	dlat, dlon := math.Sin(rad(q.lat-p.lat)/2), math.Sin(rad(q.lon-p.lon)/2)
	return 2 * radius * math.Asin(math.Sqrt(dlat*dlat+math.Cos(rad(p.lat))*math.Cos(rad(q.lat))*dlon*dlon))
}

// judge says which of the landings are worth a look, or lists them all when
// no aircraft has enough history to tell.
func (r *MergersReport) judge(l landingRecord, names []string, places []position, rules mergersRules) {
	if len(l.months) == 0 {
		switch {
		case len(r.Aircraft)+r.LeftOut == 0:
			r.TurnOn = []string{rules.AircraftSource, rules.VisitsSource}
		case len(r.Aircraft) > 0 && !r.formerOwners():
			r.TurnOn = []string{rules.VisitsSource}
		}
		return
	}

	r.Notes = rules.Notes
	for _, m := range r.Recent {
		if !l.months[m] {
			r.NoRecord = append(r.NoRecord, m)
		}
	}
	fleet := map[string]StoredAircraft{}
	compared := func(registration string) bool { return fleet[registration].Earlier >= rules.MinHistoryMonths }
	for _, a := range r.Aircraft {
		fleet[a.Registration] = a
		if compared(a.Registration) {
			r.Compared++
		}
	}
	if r.TooShort = r.Compared == 0; r.TooShort {
		r.Landings = l.all.list()
		return
	}

	for _, a := range l.lately.list() {
		switch {
		case l.earlier[a.Code] != nil: // not new, whichever of its aircraft landed there
		case a.at.known() && slices.ContainsFunc(places, func(p position) bool { return p.km(a.at) <= rules.NearKm }):
			r.NearOwn++
		case !slices.ContainsFunc(a.Aircraft, compared):
			// an aircraft just bought, or just looked up, brings its old habits
			r.NotJudged++
		default:
			r.Visits = append(r.Visits, r.visit(a, fleet, compared, names))
		}
	}
	slices.SortFunc(r.Visits, visitOrder)

	for _, a := range l.all.list() {
		if l.earlier[a.Code] != nil && len(r.Regular) < rules.RegularAirports {
			r.Regular = append(r.Regular, a)
		}
	}
}

// formerOwners reports whether any stored month was not counted as one that
// may be a former owner's.
func (r *MergersReport) formerOwners() bool {
	return slices.ContainsFunc(r.Aircraft, func(a StoredAircraft) bool { return a.NotCounted > 0 })
}

// visit says why landings at a new airport are worth a look. The months it
// states are each aircraft's own: one that was looked up later than another,
// or whose months have a gap, was seen for less time.
func (r *MergersReport) visit(a AirportLandings, fleet map[string]StoredAircraft, compared func(string) bool,
	names []string) AirportVisit {
	var seen, short []string
	for _, reg := range a.Aircraft {
		earlier := fleet[reg].Earlier
		switch last := monthsFrom(fleet[reg].First, r.Recent[0]); {
		case !compared(reg):
			short = append(short, reg+" ("+counted(earlier, "earlier month", "earlier months")+")")
		case earlier < last:
			seen = append(seen, fmt.Sprintf("%d of the last %d for %s", earlier, last, reg))
		default:
			seen = append(seen, fmt.Sprintf("%d for %s", earlier, reg))
		}
	}

	v := AirportVisit{AirportLandings: a, Reasons: []string{
		"no landing there in the earlier months counted: " + strings.Join(seen, ", "),
	}}
	if len(short) > 0 {
		v.Reasons = append(v.Reasons, "too little history to say the same of "+strings.Join(short, ", "))
	}
	v.Reasons = append(v.Reasons, counted(a.Landings, "landing", "landings")+" by "+
		counted(len(a.Aircraft), "aircraft", "aircraft"))
	if c, ok := semantics.CompanyAtAirport(a.Code); ok {
		if slices.ContainsFunc(names, c.Named) {
			v.Reasons = append(v.Reasons, "the airport points to the subject itself")
		} else {
			v.PointsTo = c.Company
			v.Reasons = append(v.Reasons, "the airport points to one large company: "+c.Company)
		}
	}
	return v
}

// visitOrder is the order the visits worth a look are read in: those at an
// airport that points to one company first, and within them, as within the
// rest, the most landings first, then the most months, then the airport's
// code. So repeated visits to an airport that points to one company lead. It
// is an order to read them in, not a score.
func visitOrder(a, b AirportVisit) int {
	none := func(v AirportVisit) int {
		if v.PointsTo == "" {
			return 1
		}
		return 0
	}
	return cmp.Or(cmp.Compare(none(a), none(b)), cmp.Compare(b.Landings, a.Landings),
		cmp.Compare(len(b.Months), len(a.Months)), cmp.Compare(a.Code, b.Code))
}

// counted is a number with what it counts.
func counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
