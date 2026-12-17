// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package overture finds the places listed at a street address in Overture
// Maps' places, an open (ODbL) map of businesses and other places, and the
// websites they list. The places are published as Parquet files on Amazon S3
// and Azure; nothing is downloaded whole. The latest release is read from
// Overture's catalog, and for an address with a position only the files whose
// box holds it are opened, only the row groups whose statistics hold it are
// read, and only the columns a place is matched and stored from. Each file's
// footer is kept on disk for the release.
//
// A place is matched by its listed address (country, house number, street
// and unit), never by nearness alone. A place that lists a website is stored
// as an Organization tied to the address through a ContactRecord, as the
// OpenStreetMap pivot does, and its websites are stored as pages it lists,
// not as its official website: what an address's places list is weighed as
// corroboration, so the domains are left as candidates for a person to
// review and never brought into scope by this alone.
package overture

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apache/arrow-go/v18/parquet/metadata"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	afmt "github.com/owasp-amass/amass/v5/internal/afmt"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	"golang.org/x/time/rate"
)

const (
	// releaseTTL is how long the catalog's answer is used before the
	// latest release is asked for again.
	releaseTTL = 24 * time.Hour
	// filePad widens a file's box, in degrees, for a position at its edge.
	filePad = 0.01
	// placePad is how far, in degrees (about 200 m), a place listed at the
	// address may be from the address's position: geocoders and place
	// records put the same building in slightly different spots.
	placePad = 0.002
	// minConfidence is the least confidence Overture gives a place that is
	// stored.
	minConfidence = 0.5
	// keptGroups is how many row groups' places are kept in memory: nearby
	// addresses read the same ones.
	keptGroups = 8
)

func userAgent() string {
	return "OWASP-Amass/" + strings.TrimPrefix(afmt.Version, "v") + " (https://github.com/owasp-amass/amass)"
}

// The collections read: the places, and the addresses.
const (
	placesCollection    = "places/place"
	addressesCollection = "addresses/address"
)

type plugin struct {
	name string
	stac string
	// collection is the release's collection the plugin reads
	collection string
	source     *et.Source
	log        *slog.Logger
	cache      footerCache
	// public and own pace the Nominatim servers the addresses collector
	// asks for an address's area, shared with the Nominatim collector
	public, own *rate.Limiter

	mu    sync.Mutex
	rel   *release
	relAt time.Time
	metas map[string]*fileMeta
	// groups are row groups read, kept: []place or []addressPoint
	groups  map[string]any
	order   []string
	reading sync.Mutex
}

// fileMeta is a file's footer, read once.
type fileMeta struct {
	meta *metadata.FileMetaData
	size int64
}

// NewOverture returns the Overture Maps places collector.
func NewOverture() et.Plugin {
	return &plugin{
		name:       "Overture-Places",
		stac:       stacRoot,
		collection: placesCollection,
		source:     &et.Source{Name: "Overture-Places", Confidence: 70},
		cache:      footerCache{dir: filepath.Join(os.TempDir(), "amass-overture")},
		metas:      map[string]*fileMeta{},
		groups:     map[string]any{},
	}
}

func (p *plugin) Name() string { return p.name }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)
	if p.collection == addressesCollection {
		return p.startAddresses(r)
	}

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-StreetAddress",
		Position:     43,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.Organization)},
		EventType:    oam.StreetAddress,
		Callback:     p.check,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() { p.log.Info("Plugin stopped") }

func (p *plugin) check(e *et.Event) error {
	loc, ok := e.Entity.Asset.(*contact.StreetAddress)
	if !ok {
		return errors.New("failed to extract the StreetAddress asset")
	}
	if strings.TrimSpace(loc.StreetName) == "" && strings.TrimSpace(loc.Address) != "" {
		if parsed := support.ParseStreetAddress(loc.Address); parsed != nil {
			loc = parsed
		}
	}
	if strings.TrimSpace(loc.BuildingNumber) == "" || strings.TrimSpace(loc.StreetName) == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.StreetAddress), string(oam.Organization), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Minute)
	defer cancel()
	// an address without a position is not marked: it is looked at again
	// once a geocoder has placed it
	geo := support.GeoLocationOf(ctx, e.Session, e.Entity)
	if geo == nil {
		return nil
	}

	places, err := p.placesNear(ctx, e, geo.Latitude, geo.Longitude)
	if err != nil {
		e.Session.Log().Info("Overture places could not be read", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	for i := range places {
		pl := &places[i]
		if worthStoring(pl) && pl.near(geo.Latitude, geo.Longitude, placePad) && atAddress(loc, pl) {
			p.store(e, pl)
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// worthStoring reports whether a place is worth storing: named, not closed for
// good, listed with some confidence, and with a website to weigh.
func worthStoring(pl *place) bool {
	return strings.TrimSpace(pl.Name) != "" && pl.Status != "permanently_closed" &&
		pl.Confidence >= minConfidence && len(pl.Websites) > 0
}

// placesNear returns the places in the row groups that may hold the point.
func (p *plugin) placesNear(ctx context.Context, e *et.Event, lat, lon float64) ([]place, error) {
	rel, err := p.release(ctx, e)
	if err != nil {
		return nil, err
	}

	// one address is read at a time, so two nearby addresses do not both
	// fetch the same row group
	p.reading.Lock()
	defer p.reading.Unlock()

	var out []place
	for _, pt := range rel.covering(lat, lon, filePad) {
		src := &remoteFile{ctx: ctx, client: support.BulkClient(e), url: pt.URL}
		fm, err := p.fileMeta(rel.Name, src)
		if err != nil {
			return nil, err
		}
		src.size = fm.size

		cols, box := columns(fm.meta)
		for _, rg := range rowGroups(fm.meta, box, lat, lon, placePad) {
			key := pt.URL + "#" + strconv.Itoa(rg)
			if kept, ok := p.kept(key); ok {
				places, _ := kept.([]place)
				out = append(out, places...)
				continue
			}
			e.Session.NetSem().Acquire()
			places, err := readGroup(ctx, src, fm.meta, cols, rg)
			e.Session.NetSem().Release()
			if err != nil {
				return nil, err
			}
			p.keep(key, places)
			out = append(out, places...)
		}
	}
	return out, nil
}

// release returns the latest release, asking the catalog once a day.
func (p *plugin) release(ctx context.Context, e *et.Event) (*release, error) {
	p.mu.Lock()
	if p.rel != nil && time.Since(p.relAt) < releaseTTL {
		rel := p.rel
		p.mu.Unlock()
		return rel, nil
	}
	p.mu.Unlock()

	rel, err := p.latestRelease(ctx, e)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		if p.rel != nil {
			// the last release read is still good to read
			return p.rel, nil
		}
		return nil, err
	}
	if p.rel == nil || p.rel.Name != rel.Name {
		p.metas = map[string]*fileMeta{}
		p.groups = map[string]any{}
		p.order = nil
	}
	p.rel, p.relAt = rel, time.Now()
	return rel, nil
}

// fileMeta returns a file's footer: from memory, from the disk, or from the
// file.
func (p *plugin) fileMeta(rel string, src *remoteFile) (*fileMeta, error) {
	p.mu.Lock()
	fm, ok := p.metas[src.url]
	p.mu.Unlock()
	if ok {
		return fm, nil
	}

	footer, size := p.cache.load(rel, src.url)
	fresh := footer == nil
	if fresh {
		var err error
		if footer, size, err = src.footer(); err != nil {
			return nil, err
		}
	}
	meta, err := metadata.NewFileMetaData(footer, nil)
	if err != nil {
		return nil, err
	}
	meta.SetSourceFileSize(size)
	if fresh {
		p.cache.store(rel, src.url, footer, size)
	}

	fm = &fileMeta{meta: meta, size: size}
	p.mu.Lock()
	p.metas[src.url] = fm
	p.mu.Unlock()
	return fm, nil
}

// kept returns a row group's features kept in memory.
func (p *plugin) kept(key string) (any, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.groups[key]
	return v, ok
}

// keep holds a row group's features, letting the oldest go.
func (p *plugin) keep(key string, v any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.groups[key]; ok {
		return
	}
	p.groups[key] = v
	p.order = append(p.order, key)
	for len(p.order) > keptGroups {
		delete(p.groups, p.order[0])
		p.order = p.order[1:]
	}
}
