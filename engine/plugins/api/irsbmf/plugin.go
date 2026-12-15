// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package irsbmf finds the tax-exempt organizations registered at a US street
// address in the IRS's Exempt Organizations Business Master File Extract, a
// free, keyless monthly file of every organization the IRS has recognized as
// tax-exempt, by state. The file of the address's state is downloaded once a
// month and kept on disk; an organization is matched by its ZIP code, house
// number, street and unit, never by its town alone.
//
// Each organization is stored with its EIN (the Identifier the ProPublica
// collector stores too) and tied to the address through a ContactRecord. An
// address that more than maxAtAddress organizations list, such as an
// accountant's or a registered agent's, names none of them as its own: it is
// reported as shared and nothing is stored.
package irsbmf

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
)

const (
	// fileTTL is how long a state's file is used: the IRS posts a new
	// extract each month.
	fileTTL = 30 * 24 * time.Hour
	// fileTimeout bounds one file's download.
	fileTimeout = 10 * time.Minute
	// maxFileBytes bounds one state's file (the largest are about 40 MB).
	maxFileBytes = 256 << 20
	// maxAtAddress is the most organizations an address may list and still
	// be taken for theirs. The street-address seed reports an address held
	// by more than ten organizations as shared, alike.
	maxAtAddress = 10
)

// fileBase is where the IRS posts the state files (eo_ny.csv and so on).
const fileBase = "https://www.irs.gov/pub/irs-soi/"

type plugin struct {
	name   string
	base   string
	dir    string
	source *et.Source
	log    *slog.Logger

	mu     sync.Mutex
	states map[string]*stateFile
}

// stateFile is one state's organizations, by ZIP code.
type stateFile struct {
	byZIP  map[string][]record
	loaded time.Time
}

// NewIRSBMF returns the IRS Exempt Organizations Business Master File
// collector.
func NewIRSBMF() et.Plugin {
	return &plugin{
		name:   "IRS-EO-BMF",
		base:   fileBase,
		dir:    filepath.Join(os.TempDir(), "amass-irs-eo-bmf"),
		source: &et.Source{Name: "IRS-EO-BMF", Confidence: 90},
		states: map[string]*stateFile{},
	}
}

func (p *plugin) Name() string { return p.name }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-StreetAddress",
		Position:     44,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.Organization), string(oam.Identifier)},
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
	state := stateCode(loc)
	zip := zip5(loc.PostalCode)
	if state == "" || zip == "" || strings.TrimSpace(loc.BuildingNumber) == "" ||
		strings.TrimSpace(loc.StreetName) == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.StreetAddress), string(oam.Organization), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	sf, err := p.state(e, state)
	if err != nil {
		// not marked: the address is looked at again once the file is had
		e.Session.Log().Info("the IRS exempt organizations file could not be read", "state", state,
			"error", err, slog.Group("plugin", "name", p.name))
		return nil
	}

	var found []record
	for _, rec := range sf.byZIP[zip] {
		if support.SameStreetLine(loc, support.SplitStreetLine(rec.Street), "US") {
			found = append(found, rec)
		}
	}
	switch {
	case len(found) > maxAtAddress:
		e.Session.Log().Info("a shared address: more exempt organizations are registered at it than are taken "+
			"for its own", "address", loc.Address, "organizations", len(found), "most", maxAtAddress,
			slog.Group("plugin", "name", p.name))
	default:
		for _, rec := range found {
			p.store(e, state, rec)
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// stateCode returns the file the address is in: its state's two letters,
// or "pr" for Puerto Rico, or "" outside the files.
func stateCode(loc *contact.StreetAddress) string {
	switch strings.ToUpper(support.CountryToAlpha2Code(strings.TrimSpace(loc.Country))) {
	case "PR":
		return "pr"
	case "US":
	default:
		return ""
	}

	st := strings.ToUpper(strings.TrimSpace(loc.Province))
	if st == "PR" {
		return "pr"
	}
	// the island areas have no file of their own
	if len(st) != 2 || islandAreas[st] || !support.IsSubdivision("US", st) {
		return ""
	}
	return strings.ToLower(st)
}

// islandAreas are the US island areas, with no file of their own.
var islandAreas = map[string]bool{"AS": true, "GU": true, "MP": true, "UM": true, "VI": true}

// zip5 returns the five-digit ZIP code of a ZIP or ZIP+4, or "".
func zip5(zip string) string {
	zip = strings.TrimSpace(zip)
	if len(zip) < 5 {
		return ""
	}
	for _, r := range zip[:5] {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return zip[:5]
}

// state returns a state's organizations, downloading its file when it is
// missing or a month old.
func (p *plugin) state(e *et.Event, st string) (*stateFile, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if sf, ok := p.states[st]; ok && time.Since(sf.loaded) < fileTTL {
		return sf, nil
	}
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return nil, err
	}

	path := filepath.Join(p.dir, "eo_"+st+".csv")
	if err := support.CachedDownload(e, p.base+"eo_"+st+".csv", path, fileTTL, fileTimeout, maxFileBytes); err != nil {
		if _, serr := os.Stat(path); serr != nil {
			return nil, err
		}
		// an older copy is still good to read
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	byZIP, err := readFile(f)
	if err != nil {
		return nil, err
	}
	sf := &stateFile{byZIP: byZIP, loaded: time.Now()}
	p.states[st] = sf
	return sf, nil
}
