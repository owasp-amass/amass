// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"hash/fnv"

	oam "github.com/owasp-amass/open-asset-model"
)

// typeColors are the colors of the asset types in every drawing (CSS color
// names, which Graphviz reads in its svg color scheme).
var typeColors = map[string]string{
	string(oam.Account):          "chocolate",
	string(oam.AutnumRecord):     "yellow",
	string(oam.AutonomousSystem): "blue",
	string(oam.ContactRecord):    "cornsilk",
	string(oam.DomainRecord):     "yellow",
	string(oam.File):             "azure",
	string(oam.FQDN):             "green",
	string(oam.FundsTransfer):    "red",
	string(oam.GeoLocation):      "darkgray",
	string(oam.Identifier):       "chocolate",
	string(oam.IPAddress):        "orange",
	string(oam.IPNetRecord):      "yellow",
	string(oam.StreetAddress):    "darkgray",
	string(oam.Netblock):         "pink",
	string(oam.Organization):     "aqua",
	string(oam.Person):           "bisque",
	string(oam.Phone):            "coral",
	string(oam.Product):          "darkslategrey",
	string(oam.ProductRelease):   "darkslategrey",
	string(oam.Service):          "darkslategrey",
	string(oam.StorageBucket):    "darkslategrey",
	string(oam.TLSCertificate):   "deeppink",
	string(oam.URL):              "azure",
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

// NodeColor returns a node's color: its ring's in the correlation view, its
// asset type's otherwise, and gray for a type with none.
func NodeColor(n Node) string {
	if c, ok := ringColors[n.Ring]; ok {
		return c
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
