// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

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
