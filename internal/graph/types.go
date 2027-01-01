// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PersonAlias is the property that keeps another name a person is known
// by, such as the one a merge kept when it showed a fuller name. Names of
// people are not identifiers: many people share one, so the name stays on
// the person's own record instead of linking records.
const PersonAlias = "also_known_as"

// IssuerCheckProp is the property kept on a certificate that Amass has only
// on a server's own word: one a host presented in a TLS handshake, or one a
// domain's own record points to. Its value says whether the certificate's
// chain was verified against the public certificate authorities. Anyone can
// make a certificate that names any organization and any domains, so only a
// verified one (IssuerVerified) carries an authority's word; one that is
// IssuerUnverified is evidence of what the server presents and nothing
// more. A certificate from a certificate transparency log has no such
// property: a log only takes certificates an authority issued.
const (
	IssuerCheckProp  = "issuer_check"
	IssuerVerified   = "verified"
	IssuerUnverified = "unverified"
)

// SOAMNameProp is the property a zone's apex keeps its SOA record's primary
// name server in when that server is the apex itself: an asset cannot be
// related to itself, so the DNS plugin stores the name instead of the
// dns_record relation it otherwise makes.
const SOAMNameProp = "soa_mname"

// ZoneAnsweredByProp is the property the apex of a zone keeps for each name
// server that, asked directly, answered for the zone with authority: the
// server's name. The DNS plugin asks a candidate domain's name servers that
// are in scope, and the related-domain lens reads the answer.
const ZoneAnsweredByProp = "zone_answered_by"

// SweptByProp is the property an IP address keeps when a neighborhood sweep
// stored it: the name of the source that swept. It is written in an active
// run whose options.sweep_probes holds back the probes of swept addresses
// that show no DNS name, and counts for the run that wrote it.
const SweptByProp = "swept_by"

// DMARCAcceptedByProp is the property the apex of a zone keeps for each
// domain that accepts its DMARC reports by publishing the record for it
// (RFC 7489 section 7.1): the receiving domain's name.
const DMARCAcceptedByProp = "dmarc_reports_accepted_by"

// UncertainNameProp is the property that keeps, on the record that gave it,
// a name found in a person's field whose kind the evidence does not settle,
// until a model or a person decides whether it names a person or an
// organization (review.NameKindProposal).
const UncertainNameProp = "uncertain_name"

type Asset struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Key       string    `json:"key"`
	Content   any       `json:"content,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
	// Display is the name to show for an asset stored under a normalized
	// one: an organization's name as written. AssetLabel prefers it.
	Display string `json:"display,omitempty"`
}

type Relation struct {
	ID        string `json:"id"`
	FromID    string `json:"from_id"`
	ToID      string `json:"to_id"`
	Label     string `json:"label"`
	Type      string `json:"type"`
	Direction string `json:"direction,omitempty"`
	// Content holds the stored relation's own fields, such as a port
	// relation's port number and protocol.
	Content   any       `json:"content,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
}

// Evidence is one tag on an asset or relation. Collector is the source that
// recorded a property ("" for a source tag, whose SourceID names it, and for
// a property stored before properties carried their source): the same
// property from two collectors is two pieces of evidence.
type Evidence struct {
	ID        string    `json:"id"`
	SubjectID string    `json:"subject_id"`
	SourceID  string    `json:"source_id,omitempty"`
	Collector string    `json:"collector,omitempty"`
	Kind      string    `json:"kind"`
	Property  any       `json:"property,omitempty"`
	LastSeen  time.Time `json:"last_seen"`
	// CreatedAt is when the evidence was first stored: a property whose value
	// changed is a new piece of evidence, so it dates the change.
	CreatedAt time.Time `json:"created_at,omitzero"`
}

// Graph is the only data interface available to an agent. No mutations or raw SQL.
type Graph interface {
	GetAsset(context.Context, string) (Asset, error)
	FindAssets(context.Context, string, time.Time, int) ([]Asset, error)
	Edges(context.Context, string, string, string, time.Time) ([]Relation, error)
	Evidence(context.Context, string, int) ([]Evidence, error)
}

// OrganizationLookup resolves an exact organization name using repository
// content queries rather than enumerating an arbitrary first page of assets.
// Callers must handle zero and multiple matching organizations explicitly.
type OrganizationLookup interface {
	LookupOrganizations(context.Context, string, int) ([]Asset, error)
}

// OrganizationResolver exposes bounded, provenance-labeled entity candidates.
type OrganizationResolver interface {
	ResolveOrganizations(context.Context, OrganizationQuery, int) (OrganizationResolution, error)
}

// BoundedGraph is the database-backed capability required by agent walks.
// Unsupported repositories fail closed rather than materializing all edges.
// EdgeEvidenceReader disambiguates relation tags from asset tags, even when
// asset IDs and edge IDs happen to share the same string representation.
type EdgeEvidenceReader interface {
	EdgeEvidence(context.Context, string, int) ([]Evidence, error)
}

// MaxEdgeRead is the largest limit a BoundedGraph accepts in one read; the
// SQL and Neo4j repositories reject larger limits.
const MaxEdgeRead = 500

// BoundedGraph reads at most limit (1..MaxEdgeRead) edges of an asset and
// reports whether more exist.
type BoundedGraph interface {
	EdgesLimited(context.Context, string, string, string, time.Time, int) ([]Relation, bool, error)
}

// PagedGraph reads an asset's edges past the first bounded page:
// EdgesPage(ctx, id, direction, label, since, cursor, limit) returns the
// page after cursor ("" for the first) and the cursor of the next page (""
// after the last). The cursor is a keyset position, so edges written while
// a reader pages do not shift later pages.
type PagedGraph interface {
	EdgesPage(context.Context, string, string, string, time.Time, string, int) ([]Relation, string, error)
}

// AssetBatchReader reads many assets at once. The result holds the assets
// found, by ID; an ID with no asset is absent.
type AssetBatchReader interface {
	GetAssets(ctx context.Context, ids []string) (map[string]Asset, error)
}

// LabeledEdgeReader reads an asset's edges in one direction with up to
// perLabel (1..MaxEdgeRead) edges for each of the labels (every label when
// none are given) in one read. more names the labels with edges beyond
// perLabel; each label's edges are what EdgesLimited returns for it alone.
type LabeledEdgeReader interface {
	EdgesPerLabel(ctx context.Context, id, direction string, labels []string, since time.Time,
		perLabel int) (edges []Relation, more []string, err error)
}

// MultiEdgeReader reads the edges of many assets in one direction ("in" or
// "out"), with one label unless it is empty, and up to perAsset
// (1..MaxEdgeRead) edges for each, in one read. The result holds each
// asset's edges by ID; more names the assets with edges beyond perAsset.
// Each asset's edges are what EdgesLimited returns for it alone.
type MultiEdgeReader interface {
	EdgesForAssets(ctx context.Context, ids []string, direction, label string, since time.Time,
		perAsset int) (edges map[string][]Relation, more map[string]bool, err error)
}

// EvidenceBatchReader reads the evidence of many assets in one read: by
// asset ID, up to limit of each one's properties, as Evidence returns them.
// An asset with none is absent.
type EvidenceBatchReader interface {
	EvidenceForAssets(ctx context.Context, ids []string, limit int) (map[string][]Evidence, error)
}

// URLBatchReader finds many stored URLs in one read, by the URL asked for,
// its scheme and host in lower case. One that is not stored is absent.
type URLBatchReader interface {
	AssetsAtURLs(ctx context.Context, urls []string) (map[string]Asset, error)
}

type Limits struct {
	MaxDepth     int
	MaxNodes     int
	MaxEdges     int
	MaxPerNode   int
	MaxFind      int
	MaxEvidence  int
	MaxToolCalls int
	MaxToolBytes int
}

func DefaultLimits() Limits {
	return Limits{MaxDepth: 16, MaxNodes: 100, MaxEdges: 200, MaxPerNode: 40, MaxFind: 50,
		MaxEvidence: 50, MaxToolCalls: 10, MaxToolBytes: 64000}
}

func (l Limits) Validate() error {
	if l.MaxDepth < 1 || l.MaxDepth > 32 || l.MaxNodes < 1 || l.MaxNodes > 2000 ||
		l.MaxEdges < 1 || l.MaxEdges > 4000 || l.MaxPerNode < 1 || l.MaxPerNode > 500 ||
		l.MaxFind < 1 || l.MaxFind > 1000 || l.MaxEvidence < 1 || l.MaxEvidence > 500 ||
		l.MaxToolCalls < 1 || l.MaxToolCalls > 40 || l.MaxToolBytes < 1024 || l.MaxToolBytes > 1048576 {
		return errors.New("limits outside approved bounds")
	}

	return nil
}

type WalkRequest struct {
	StartID   string `json:"start_id"`
	Direction string `json:"direction,omitempty"`
	Label     string `json:"label,omitempty"`
	Depth     int    `json:"depth,omitempty"`
	Since     string `json:"since,omitempty"`
}

type WalkResult struct {
	Nodes     []Asset    `json:"nodes"`
	Edges     []Relation `json:"edges"`
	Truncated bool       `json:"truncated"`
	Reason    string     `json:"reason,omitempty"`
}

func DateSince(s string) (time.Time, error) {
	if strings.TrimSpace(s) == "" {
		return time.Time{}, nil
	}

	t, e := time.Parse(time.RFC3339, s)
	if e != nil {
		return time.Time{}, fmt.Errorf("since must be RFC3339: %w", e)
	}

	return t, nil
}

// Walk uses BFS with a deterministic visit order for bounded graph expansion.
func Walk(ctx context.Context, graph Graph, l Limits, r WalkRequest) (WalkResult, error) {
	var out WalkResult
	if err := l.Validate(); err != nil {
		return out, err
	}
	if r.StartID == "" {
		return out, errors.New("start_id required")
	}
	if r.Depth == 0 {
		r.Depth = 1
	}
	if r.Depth < 1 || r.Depth > l.MaxDepth {
		return out, errors.New("depth exceeds policy")
	}
	if r.Direction == "" {
		r.Direction = "both"
	}
	if r.Direction != "both" && r.Direction != "in" && r.Direction != "out" {
		return out, errors.New("direction must be in, out or both")
	}

	since, err := DateSince(r.Since)
	if err != nil {
		return out, err
	}

	limited, ok := graph.(BoundedGraph)
	if !ok {
		return out, errors.New("graph repository lacks bounded edge queries")
	}

	a, err := graph.GetAsset(ctx, r.StartID)
	if err != nil {
		return out, err
	}

	out.Nodes = append(out.Nodes, a)
	type item struct {
		id    string
		depth int
	}
	queue := []item{{r.StartID, 0}}
	seen := map[string]bool{r.StartID: true}
	edgeIDs := map[string]bool{}
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return out, err
		}

		current := queue[0]
		queue = queue[1:]
		if current.depth >= r.Depth {
			continue
		}

		edges, more, err := limited.EdgesLimited(ctx, current.id, r.Direction, r.Label, since, l.MaxPerNode)
		if err != nil {
			return out, err
		}
		if len(edges) > l.MaxPerNode {
			return out, errors.New("bounded graph adapter violated row limit")
		}
		if more {
			out.Truncated = true
			out.Reason = "per-node edge limit"
		}
		for _, edge := range edges {
			if !edgeIDs[edge.ID] {
				if len(out.Edges) >= l.MaxEdges {
					out.Truncated = true
					out.Reason = "edge limit"
					return out, nil
				}

				edgeIDs[edge.ID] = true
				out.Edges = append(out.Edges, edge)
			}

			nextID := edge.ToID
			if current.id == edge.ToID {
				nextID = edge.FromID
			}
			if seen[nextID] {
				continue
			}
			if len(out.Nodes) >= l.MaxNodes {
				out.Truncated = true
				out.Reason = "node limit"
				return out, nil
			}

			next, err := graph.GetAsset(ctx, nextID)
			if err != nil {
				return out, err
			}

			seen[nextID] = true
			out.Nodes = append(out.Nodes, next)
			queue = append(queue, item{nextID, current.depth + 1})
		}
	}

	return out, nil
}
