// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"io"
	"strconv"
	"strings"
)

// The versions of the asset and the difference records. Each changes when
// a field is renamed, removed or changes its meaning; a new field does not
// change it.
const (
	AssetSchema      = "amass.asset/1"
	DifferenceSchema = "amass.difference/1"
)

// Asset is one asset of a subject, as an inventory lists assets: what kind
// it is and what names it.
type Asset struct {
	Schema      string `json:"schema"`
	Time        string `json:"time"`
	Subject     string `json:"subject"`
	SubjectType string `json:"subject_type"`
	// Kind is the kind of asset (name, address, network, domain, asn,
	// certificate, service, url, bucket, account, software, app,
	// organization) and Asset what names it; AssetType and AssetID are its
	// type and ID in the Asset Database.
	Kind      string `json:"kind"`
	Asset     string `json:"asset"`
	AssetType string `json:"asset_type"`
	AssetID   string `json:"asset_id,omitempty"`
	// Addresses are the addresses a name points at.
	Addresses []string `json:"addresses,omitempty"`
	// Owner is the organization the subject's assets are attributed to.
	Owner       string `json:"owner,omitempty"`
	FirstStored string `json:"first_stored,omitempty"`
	LastSeen    string `json:"last_seen,omitempty"`
	// Version is a product's versions Amass sees running, separated by
	// commas, and Expires when a certificate expires.
	Version string `json:"version,omitempty"`
	Expires string `json:"expires,omitempty"`
}

// assetColumns are the CSV columns, in order. A new field is added at the
// end, so a reader of the earlier columns still reads them.
var assetColumns = []string{"schema", "time", "subject", "subject_type", "kind", "asset", "asset_type", "asset_id",
	"addresses", "owner", "first_stored", "last_seen", "version", "expires"}

// AssetColumns are the CSV columns of assets, in order.
func AssetColumns() []string { return append([]string{}, assetColumns...) }

func (a Asset) name() string      { return "asset" }
func (a Asset) stamp() string     { return a.Time }
func (a Asset) columns() []string { return assetColumns }

func (a Asset) row() []string {
	return []string{a.Schema, a.Time, a.Subject, a.SubjectType, a.Kind, a.Asset, a.AssetType, a.AssetID,
		strings.Join(a.Addresses, " "), a.Owner, a.FirstStored, a.LastSeen, a.Version, a.Expires}
}

// WriteAssets writes the assets in the format: one JSON object a line
// (jsonl), or CSV with a header row.
func WriteAssets(w io.Writer, format string, assets []Asset) error {
	return Write(w, format, assetColumns, Records(assets))
}

// How an inventory and Amass differ about an asset, and why.
const (
	// DifferenceUnknown is an asset Amass holds for the subject that the
	// inventory does not list; DifferenceNotSeen one the inventory lists
	// that Amass does not hold, or has not seen in the time compared;
	// DifferenceDisagree one both have and say different things about.
	DifferenceUnknown  = "unknown_to_inventory"
	DifferenceNotSeen  = "not_seen"
	DifferenceDisagree = "disagreement"

	ReasonNever     = "never"
	ReasonNotSince  = "not_since"
	ReasonAddresses = "addresses_differ"
	ReasonRetired   = "retired_but_seen"
	ReasonOwner     = "owner_differs"
	ReasonVersion   = "version_differs"
	ReasonExpiry    = "expiry_differs"
	// ReasonDangling is an address the subject's names point at, in a
	// cloud provider's published ranges, that the provider's account
	// read does not hold: whoever is given it next receives the names'
	// traffic. It is said of an unknown_to_inventory address.
	ReasonDangling = "dangling_address"
)

// Difference is one difference between an inventory and what Amass holds.
type Difference struct {
	Schema      string `json:"schema"`
	Time        string `json:"time"`
	Subject     string `json:"subject"`
	SubjectType string `json:"subject_type"`
	// Difference is unknown_to_inventory, not_seen or disagreement, and
	// Reason why: never or not_since for not_seen; addresses_differ,
	// retired_but_seen, owner_differs, version_differs or expiry_differs
	// for a disagreement; dangling_address for an address a cloud
	// account does not hold.
	Difference string `json:"difference"`
	Reason     string `json:"reason,omitempty"`
	Kind       string `json:"kind"`
	Asset      string `json:"asset"`
	AssetType  string `json:"asset_type,omitempty"`
	AssetID    string `json:"asset_id,omitempty"`
	// Row is the inventory's first row that lists the asset (a CSV
	// file's header is row 1).
	Row int `json:"row,omitempty"`
	// Inventory and Amass are what each says, for a disagreement.
	Inventory string `json:"inventory,omitempty"`
	Amass     string `json:"amass,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
	// Approximate marks a difference that rests on matching names
	// (software, organizations, an owner), which can be wrong.
	Approximate bool `json:"approximate,omitempty"`
}

// differenceColumns are the CSV columns, in order. A new field is added at
// the end, so a reader of the earlier columns still reads them.
var differenceColumns = []string{"schema", "time", "subject", "subject_type", "difference", "reason", "kind", "asset",
	"asset_type", "asset_id", "row", "inventory", "amass", "last_seen", "approximate"}

// DifferenceColumns are the CSV columns of differences, in order.
func DifferenceColumns() []string { return append([]string{}, differenceColumns...) }

func (d Difference) name() string      { return "difference" }
func (d Difference) stamp() string     { return d.Time }
func (d Difference) columns() []string { return differenceColumns }

func (d Difference) row() []string {
	row, approximate := "", ""
	if d.Row != 0 {
		row = strconv.Itoa(d.Row)
	}
	if d.Approximate {
		approximate = "true"
	}
	return []string{d.Schema, d.Time, d.Subject, d.SubjectType, d.Difference, d.Reason, d.Kind, d.Asset, d.AssetType,
		d.AssetID, row, d.Inventory, d.Amass, d.LastSeen, approximate}
}

// WriteDifferences writes the differences in the format: one JSON object a
// line (jsonl), or CSV with a header row.
func WriteDifferences(w io.Writer, format string, differences []Difference) error {
	return Write(w, format, differenceColumns, Records(differences))
}
