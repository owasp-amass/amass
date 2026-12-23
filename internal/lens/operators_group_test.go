// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func TestGroupRegistrants(t *testing.T) {
	rec := func(registrant string, contacts ...string) operatorRecord {
		return operatorRecord{registrants: []string{registrant}, contacts: contacts}
	}
	block := func(label string, recs ...operatorRecord) operatorBlock {
		return operatorBlock{label: label, records: recs}
	}

	// two registrants whose records share a contact are a group; a third
	// with contacts of its own is not part of it, and a network with no
	// registrant is not counted as read
	members, shared, read := groupRegistrants([]operatorBlock{
		block("198.51.100.0/26", rec("a", "abuse-1", "tech-1")),
		block("198.51.100.64/26", rec("a", "abuse-1")),
		block("198.51.100.128/26", rec("b", "abuse-1", "admin-2")),
		block("203.0.113.0/26", rec("c", "abuse-9")),
		block("203.0.113.64/26"),
	})
	if want := map[string]int{"a": 2, "b": 1}; !reflect.DeepEqual(members, want) {
		t.Errorf("members %v, want %v", members, want)
	}
	if want := []string{"abuse-1"}; !reflect.DeepEqual(shared, want) {
		t.Errorf("shared contacts %v, want %v", shared, want)
	}
	if read != 4 {
		t.Errorf("read %d networks with a registrant, want 4", read)
	}

	// a contact named by records of one registrant only joins nothing
	members, shared, _ = groupRegistrants([]operatorBlock{
		block("198.51.100.0/26", rec("a", "abuse-1")),
		block("198.51.100.64/26", rec("b", "abuse-2")),
	})
	if members != nil || shared != nil {
		t.Errorf("registrants with no contact in common were grouped: %v %v", members, shared)
	}

	// of two groups, the one with more networks is returned
	members, _, _ = groupRegistrants([]operatorBlock{
		block("198.51.100.0/26", rec("a", "x")),
		block("198.51.100.64/26", rec("b", "x")),
		block("203.0.113.0/26", rec("c", "y")),
		block("203.0.113.64/26", rec("d", "y")),
		block("203.0.113.128/26", rec("d", "y")),
	})
	if want := map[string]int{"c": 1, "d": 2}; !reflect.DeepEqual(members, want) {
		t.Errorf("members %v, want the larger group %v", members, want)
	}
}

// An operator whose networks are registered to several organizations that
// share registry contacts is shown with that group.
func TestRegistrantGroupOf(t *testing.T) {
	g := graphtest.NewOrgGraph()
	g.Org("cloud", "acme cloud", "", "", "")
	g.Org("reg-a", "acme networks", "", "", "")
	g.Contact("reg-a", "cr-a", "")
	g.Org("reg-b", "acme data services", "", "", "")
	g.Contact("reg-b", "cr-b", "")
	g.Graph.Assets["abuse"] = graph.Asset{ID: "abuse", Type: "ContactRecord", Key: "abuse"}

	block := func(n int, registrant string) {
		id, rec := fmt.Sprintf("nb%d", n), fmt.Sprintf("rec%d", n)
		g.Graph.Assets[id] = graph.Asset{ID: id, Type: "Netblock", Key: id,
			Content: map[string]any{"cidr": fmt.Sprintf("198.51.100.%d/30", n*4), "type": "IPv4"}}
		g.Graph.Assets[rec] = graph.Asset{ID: rec, Type: "IPNetRecord", Key: rec}
		g.Link(id, "cloud", "provider")
		g.Link(id, rec, "registration")
		g.Link(rec, registrant, "registrant_contact")
		g.Link(rec, "abuse", "abuse_contact")
	}
	block(1, "cr-a")
	block(2, "cr-a")
	block(3, "cr-b")
	block(4, "cr-b")

	ctx := context.Background()
	got := RegistrantGroupOf(ctx, g.Graph, g.Graph.Assets["cloud"])
	if got == nil || len(got.Registrants) != 2 || got.Read != 4 || len(got.Contacts) != 1 ||
		got.Contacts[0].ID != "abuse" {
		t.Fatalf("registrant group: %+v", got)
	}
	// neither registrant holds most of the networks, so no parent is proposed
	if parents, err := FindOperatorParents(ctx, g.Graph); err != nil || len(parents) != 0 {
		t.Errorf("parents %+v (%v), want none", parents, err)
	}
	if RegistrantGroupOf(ctx, g.Graph, g.Graph.Assets["reg-a"]) != nil {
		t.Error("an organization that operates no networks has a group")
	}
}
