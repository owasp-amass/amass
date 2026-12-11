// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"hash/fnv"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/lens"
	oam "github.com/owasp-amass/open-asset-model"
)

// typeColors are the colors of the asset types in every drawing, each type
// its own (CSS color names, which Graphviz reads in its svg color scheme).
var typeColors = map[string]string{
	string(oam.Account):          "chocolate",
	string(oam.AutnumRecord):     "gold",
	string(oam.AutonomousSystem): "royalblue",
	string(oam.ContactRecord):    "cornsilk",
	string(oam.DomainRecord):     "khaki",
	string(oam.File):             "lavender",
	string(oam.FQDN):             "green",
	string(oam.FundsTransfer):    "crimson",
	string(oam.GeoLocation):      "slategray",
	string(oam.Identifier):       "peru",
	string(oam.IPAddress):        "orange",
	string(oam.IPNetRecord):      "palegoldenrod",
	string(oam.StreetAddress):    "darkgray",
	string(oam.Netblock):         "hotpink",
	string(oam.Organization):     "aqua",
	string(oam.Person):           "bisque",
	string(oam.Phone):            "coral",
	string(oam.Product):          "mediumpurple",
	string(oam.ProductRelease):   "plum",
	string(oam.Service):          "teal",
	string(oam.StorageBucket):    "sienna",
	string(oam.TLSCertificate):   "deeppink",
	string(oam.URL):              "lightskyblue",
}

// TypeColors gives each asset type its color in every drawing, as a CSS
// color name; the explorer paints with the same colors.
func TypeColors() map[string]string {
	out := make(map[string]string, len(typeColors))
	for t, c := range typeColors {
		out[t] = c
	}
	return out
}

// The rings of the correlation view, from the organization outwards.
const (
	RingOrganization = "organization"
	RingInScope      = "in_scope"
	RingAdmitted     = "admitted"
	RingCandidate    = "candidate"
	RingRejected     = "rejected"
)

// Rings lists the rings in order, from the organization outwards.
var Rings = []string{RingOrganization, RingInScope, RingAdmitted, RingCandidate, RingRejected}

// ringColors are the colors of the correlation view's rings.
var ringColors = map[string]string{
	RingOrganization: "aqua",
	RingInScope:      "#2e7d32",
	RingAdmitted:     "#66bb6a",
	RingCandidate:    "#ffa726",
	RingRejected:     "#9e9e9e",
}

// signalPalette colors the signals that tie a domain to an organization.
var signalPalette = []string{"#4e79a7", "#f28e2b", "#e15759", "#76b7b2", "#59a14f", "#edc948", "#b07aa1",
	"#ff9da7", "#9c755f", "#bab0ac"}

// groupPalette colors the parties hosting a subject in the infrastructure
// view: twelve hues that stay apart on a dark background.
var groupPalette = []string{"#f6a623", "#4fc3f7", "#ef5350", "#ab47bc", "#26a69a", "#ffee58", "#ec407a",
	"#7e57c2", "#9ccc65", "#ff7043", "#29b6f6", "#d4e157"}

// fixedGroupColors are the groups that mean the same in every drawing.
var fixedGroupColors = map[string]string{
	"own":                      "#2e7d32",
	lens.PrivateAddresses:      "#9e9e9e",
	lens.UnattributedAddresses: "#757575",
}

// GroupColor returns the color of a party hosting a subject, the same for
// the party in every drawing.
func GroupColor(group string) string {
	if c, ok := fixedGroupColors[group]; ok {
		return c
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(group)))
	return groupPalette[h.Sum32()%uint32(len(groupPalette))]
}

// NodeColor returns a node's color: its ring's in the correlation view, its
// hosting party's in the infrastructure view (the subject itself aqua), its
// asset type's otherwise, and gray for a type with none.
func NodeColor(n Node) string {
	if c, ok := ringColors[n.Ring]; ok {
		return c
	}
	if n.Group != "" {
		return GroupColor(n.Group)
	}
	if n.Layer == LayerDomain {
		return "aqua"
	}
	if c, ok := typeColors[n.Type]; ok {
		return c
	}
	return "gray"
}

// SignalColor returns the color of a signal, the same for the signal in
// every drawing; an edge that stands for no signal has none.
func SignalColor(kind string) string {
	if kind == "" {
		return ""
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(kind))
	return signalPalette[h.Sum32()%uint32(len(signalPalette))]
}
