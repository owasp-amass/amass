// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"time"

	"github.com/owasp-amass/amass/v6/config"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassdb "github.com/owasp-amass/amass/v6/internal/db"
	amassdns "github.com/owasp-amass/amass/v6/internal/net/dns"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
)

// AddSource records src as a source of an entity. The same source written on
// the entity by the session within writtenFor is not written again: the
// database would store nothing new.
func AddSource(ctx context.Context, sess et.Session, ent *dbt.Entity, src *et.Source) {
	if ent == nil || src == nil {
		return
	}

	key := "src|" + ent.ID + "|" + sourceKey(src)
	if _, ok := recentWrite(sess.ID(), key); ok {
		return
	}
	_, err := sess.DB().CreateEntityProperty(ctx, ent, &general.SourceProperty{
		DataSource: src.Name,
		Confidence: src.Confidence,
	})
	if err != nil {
		writeFailedFor(sess, "source property", err, ent.ID)
		return
	}
	noteWrite(sess, key, nil, time.Time{}, ent.ID)
}

// CreateAsset creates the asset, or finds it again, with src as one of its
// sources, and returns the entity: the one call a plugin stores an asset
// with, so that every asset shows every source that found it. The asset and
// its source are one call to the repository when it can
// (repository.AssetPropertyWriter), which writes the source while the asset
// is read back and so costs no more waiting than the asset alone. An asset
// the session stored with the source within writtenFor, with the same
// content, is not written at all: the entity that write returned is the
// answer (contentSum says which assets that holds for). With other content
// it is created and tagged in two steps, where AddSource finds the source
// written and writes nothing. An asset stored whose source was not is
// returned, and the failed write is counted.
func CreateAsset(ctx context.Context, sess et.Session, asset oam.Asset, src *et.Source) (*dbt.Entity, error) {
	ent, err := createAsset(ctx, sess, asset, src)
	// a value the database refused (clean.Refused) says something about
	// where it came from, and most callers go on without the asset: it is
	// counted by the plugin function that tried to store it
	var refused *clean.Refused
	if errors.As(err, &refused) {
		WriteFailed(sess, refusedFrom+pluginCaller(), err)
	}
	return ent, err
}

func createAsset(ctx context.Context, sess et.Session, asset oam.Asset, src *et.Source) (*dbt.Entity, error) {
	if asset == nil {
		return nil, errors.New("the asset is missing")
	}
	// a host name is stored as DNS has it; the database refuses any other
	if fqdn, ok := asset.(*oamdns.FQDN); ok && fqdn != nil {
		fqdn.Name = amassdns.StoredName(fqdn.Name)
	}

	var key string
	var sum [sha256.Size]byte
	var cached bool
	w, combined := sess.DB().(repository.AssetPropertyWriter)
	if src != nil {
		key = "asset|" + string(asset.AssetType()) + "|" + asset.Key() + "|" + sourceKey(src)
		sum, cached = contentSum(asset)
		if prev, ok := recentWrite(sess.ID(), key); ok {
			if cached && prev.entity != nil && prev.sum == sum {
				return prev.entity, nil
			}
			combined = false
		}
	}
	if src == nil || !combined {
		ent, err := sess.DB().CreateAsset(ctx, asset)
		if err == nil && ent != nil {
			AddSource(ctx, sess, ent, src)
			// only an asset whose source is written is answered from the
			// cache, so a source that failed is written with the next store
			if _, tagged := recentWrite(sess.ID(), "src|"+ent.ID+"|"+sourceKey(src)); tagged && cached {
				noteAsset(sess, key, ent, sum)
			}
		}
		return ent, err
	}

	ent, _, err := w.CreateAssetWithProperty(ctx, asset, &general.SourceProperty{DataSource: src.Name,
		Confidence: src.Confidence})
	if ent == nil {
		if err == nil {
			err = errors.New("failed to create the asset")
		}
		return nil, err
	}
	if err != nil {
		writeFailedFor(sess, "source property", err, ent.ID)
		return ent, nil
	}
	noteWrite(sess, key, nil, time.Time{}, ent.ID)
	noteWrite(sess, "src|"+ent.ID+"|"+sourceKey(src), nil, time.Time{}, ent.ID)
	if cached {
		noteAsset(sess, key, ent, sum)
	}
	return ent, nil
}

// maxCachedContent bounds the content whose digest contentSum takes.
const maxCachedContent = 64 << 10

// contentSum returns the digest of the asset's content, and whether a
// repeat of the asset may be answered from the session's cache. It may not
// for an organization or a person, which a merge deletes without the
// session that stored them knowing; for a service, whose content is a whole
// page; and for content that is large or cannot be encoded.
func contentSum(asset oam.Asset) ([sha256.Size]byte, bool) {
	switch asset.AssetType() {
	case oam.Organization, oam.Person, oam.Service:
		return [sha256.Size]byte{}, false
	}

	content, err := asset.JSON()
	if err != nil || len(content) == 0 || len(content) > maxCachedContent {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(content), true
}

// sourceKey names a source and its confidence in the session's write cache.
func sourceKey(src *et.Source) string {
	if src == nil {
		return ""
	}
	return src.Name + "|" + strconv.Itoa(src.Confidence)
}

// SourceName is the name of the collector src, the Source a property it
// stores carries ("" without one).
func SourceName(src *et.Source) string {
	if src == nil {
		return ""
	}
	return src.Name
}

// AddProperty stores a simple property on an entity, as src's, and returns
// its stored tag's ID ("" when it was not stored). A property is one per
// collector: the same name and value from two sources are two tags.
func AddProperty(ctx context.Context, sess et.Session, ent *dbt.Entity, name, value string,
	src *et.Source) string {
	if ent == nil || name == "" || value == "" {
		return ""
	}
	tag, err := sess.DB().CreateEntityProperty(ctx, ent, &general.SimpleProperty{PropertyName: name,
		PropertyValue: value, DataSource: SourceName(src)})
	if err != nil || tag == nil {
		writeFailedFor(sess, "property", err, ent.ID)
		return ""
	}
	return tag.ID
}

// AddEdgeProperty stores a simple property on an edge, as src's, such as the
// role or field that qualifies a relation.
func AddEdgeProperty(ctx context.Context, sess et.Session, edge *dbt.Edge, name, value string,
	src *et.Source) {
	if edge == nil || name == "" || value == "" {
		return
	}
	_, err := sess.DB().CreateEdgeProperty(ctx, edge, &general.SimpleProperty{PropertyName: name,
		PropertyValue: value, DataSource: SourceName(src)})
	WriteFailed(sess, "relation property", err)
}

// Relate creates the relation from one entity to another with src as its
// source, and returns the edge. An edge that already exists is returned with
// src added as one of its sources. The edge and its source are one write
// when the repository can (repository.EdgePropertyWriter), and the same
// relation with the same source written by the session within writtenFor
// returns the edge that write returned, without writing again: the database
// would store nothing new.
func Relate(ctx context.Context, sess et.Session, from *dbt.Entity, rel oam.Relation, to *dbt.Entity,
	src *et.Source) (*dbt.Edge, error) {
	if from == nil || to == nil || rel == nil {
		return nil, errors.New("the relation is missing an entity")
	}

	var key string
	if content, err := rel.JSON(); err == nil {
		key = "rel|" + from.ID + "|" + to.ID + "|" + string(content) + "|" + sourceKey(src)
		if w, ok := recentWrite(sess.ID(), key); ok && w.edge != nil {
			return w.edge, nil
		}
	}

	edge, err := writeEdge(ctx, sess, &dbt.Edge{Relation: rel, FromEntity: from, ToEntity: to}, src)
	if err == nil && key != "" {
		noteWrite(sess, key, edge, edge.LastSeen, from.ID, to.ID)
	}
	writeFailedFor(sess, "relation", err, from.ID, to.ID)
	return edge, err
}

// writeEdge writes the edge and, with src, src as its source: in one write
// when the repository can. An edge written whose source was not is returned
// with the error.
func writeEdge(ctx context.Context, sess et.Session, e *dbt.Edge, src *et.Source) (*dbt.Edge, error) {
	if src != nil {
		prop := &general.SourceProperty{DataSource: src.Name, Confidence: src.Confidence}
		if w, ok := sess.DB().(repository.EdgePropertyWriter); ok {
			edge, _, err := w.CreateEdgeWithProperty(ctx, e, prop)
			if edge == nil && err == nil {
				err = errors.New("failed to create the edge")
			}
			return edge, err
		}

		edge, err := sess.DB().CreateEdge(ctx, e)
		if err != nil {
			return nil, err
		} else if edge == nil {
			return nil, errors.New("failed to create the edge")
		}
		_, err = sess.DB().CreateEdgeProperty(ctx, edge, prop)
		return edge, err
	}

	edge, err := sess.DB().CreateEdge(ctx, e)
	if err == nil && edge == nil {
		err = errors.New("failed to create the edge")
	}
	return edge, err
}

// Link creates a simple relation labeled label from one entity to another
// with src as its source, and returns the edge, or nil when it was not
// created.
func Link(ctx context.Context, sess et.Session, from *dbt.Entity, label string, to *dbt.Entity,
	src *et.Source) *dbt.Edge {
	edge, err := Relate(ctx, sess, from, &general.SimpleRelation{Name: label}, to, src)
	if err != nil && edge == nil {
		return nil
	}
	return edge
}

// Sourced reports whether src vouched for the edge since the time: whether the
// edge carries src's source property.
func Sourced(ctx context.Context, sess et.Session, edge *dbt.Edge, since time.Time, src *et.Source) bool {
	if edge == nil || src == nil {
		return false
	}

	tags, err := sess.DB().FindEdgeTags(ctx, edge, since, src.Name)
	if err != nil {
		return false
	}
	for _, tag := range tags {
		if _, ok := tag.Property.(*general.SourceProperty); ok {
			return true
		}
	}
	return false
}

// StoredFindings returns what an expansion handler found from an entity
// before, so a handler within its TTL can dispatch it again instead of asking
// its source: the entity's outgoing edges with a label that labels lists for
// an asset type the configuration matches, whose target was seen within that
// type's TTL (the transformation from the entity's type for the plugin) and,
// unless src is nil, that src vouched for.
func StoredFindings(e *et.Event, from *dbt.Entity, fromName, plugin string, m *config.Matches,
	labels map[string][]string, src *et.Source) []*Finding {
	fromType := string(from.Asset.AssetType())

	var rels []string
	sinces := make(map[string]time.Time)
	for atype, labs := range labels {
		if !m.IsMatch(atype) {
			continue
		}
		since, err := TTLStartTime(e.Session.Config(), fromType, atype, plugin)
		if err != nil {
			continue
		}
		sinces[atype] = since
		rels = append(rels, labs...)
	}
	if len(rels) == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	edges, err := e.Session.DB().OutgoingEdges(ctx, from, time.Time{}, rels...)
	if err != nil || len(edges) == 0 {
		return nil
	}

	var findings []*Finding
	ends := amassdb.EdgeEnds(ctx, e.Session.DB(), edges, false)
	for _, edge := range edges {
		to, ok := ends[edge.ToEntity.ID]
		if !ok {
			continue
		}

		since, ok := sinces[string(to.Asset.AssetType())]
		if !ok || to.LastSeen.Before(since) {
			continue
		}
		if src != nil && !Sourced(ctx, e.Session, edge, since, src) {
			continue
		}

		findings = append(findings, &Finding{
			From:     from,
			FromName: fromName,
			To:       to,
			ToName:   to.Asset.Key(),
			Rel:      edge.Relation,
		})
	}
	return findings
}
