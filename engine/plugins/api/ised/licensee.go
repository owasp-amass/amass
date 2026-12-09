// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ised

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/dbase"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// stationRules are ised_stations.json.
type stationRules struct {
	License            string   `json:"_license"`
	About              string   `json:"_about"`
	DataURL            string   `json:"data_url"`
	Manual             string   `json:"manual"`
	RefreshDays        int      `json:"refresh_days"`
	MaxBytes           int64    `json:"max_bytes"`
	LicenseeTable      string   `json:"licensee_table"`
	KeyField           string   `json:"key_field"`
	LicenseeField      string   `json:"licensee_field"`
	CallSignWidth      int      `json:"call_sign_width"`
	OperationalBanners []string `json:"operational_banners"`
	CallSign           string   `json:"call_sign_pattern"`
	Suffixes           []string `json:"suffixes"`
	BareSuffixes       []string `json:"bare_suffixes"`
	callSign           *regexp.Regexp
}

var loadRules = sync.OnceValue(func() stationRules {
	var r stationRules
	dec := json.NewDecoder(bytes.NewReader(semantics.File("ised_stations.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		panic("ised_stations.json: " + err.Error())
	}
	if !strings.HasPrefix(r.DataURL, "https://") || !strings.HasPrefix(r.Manual, "https://") ||
		r.RefreshDays < 1 || r.MaxBytes < 1 || r.LicenseeTable == "" || r.KeyField == "" ||
		r.LicenseeField == "" || r.CallSignWidth < 1 || len(r.OperationalBanners) == 0 || len(r.Suffixes) == 0 {
		panic("ised_stations.json: data_url, manual, limits, table, fields, banners and suffixes are required")
	}
	re, err := regexp.Compile(r.CallSign)
	if err != nil {
		panic("ised_stations.json: call_sign_pattern: " + err.Error())
	}
	r.callSign = re
	return r
})

// stationKey returns the call sign the extract lists an organization's
// station by (CXXX-FM, or CXXX for an AM station), or "" when the name is
// not a Canadian call sign with a band suffix.
func stationKey(name string) string {
	n := strings.ToUpper(strings.Join(strings.Fields(name), "-"))
	call, suffix, found := strings.Cut(n, "-")
	r := loadRules()
	if !found || strings.Contains(suffix, "-") || !r.callSign.MatchString(call) || !slices.Contains(r.Suffixes, suffix) {
		return ""
	}
	if slices.Contains(r.BareSuffixes, suffix) {
		return call
	}
	return call + "-" + suffix
}

// readIndex reads the licensee table of the extract at path into the
// licensees of operational stations, by call sign.
func readIndex(path string) (map[string]string, error) {
	r := loadRules()
	z, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = z.Close() }()

	var data []byte
	for _, f := range z.File {
		if !strings.EqualFold(filepath.Base(f.Name), r.LicenseeTable) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err = io.ReadAll(io.LimitReader(rc, r.MaxBytes))
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		break
	}
	if data == nil {
		return nil, fmt.Errorf("%s is not in the extract", r.LicenseeTable)
	}

	t, err := dbase.Read(data)
	if err != nil {
		return nil, err
	}
	key, name := t.Column(r.KeyField), t.Column(r.LicenseeField)
	if key < 0 || name < 0 {
		return nil, fmt.Errorf("%s has no %s or %s field", r.LicenseeTable, r.KeyField, r.LicenseeField)
	}

	index := map[string]string{}
	for _, rec := range t.Records {
		k, licensee := []rune(rec[key]), strings.TrimSpace(rec[name])
		if len(k) <= r.CallSignWidth || licensee == "" {
			continue
		}
		call := strings.ToUpper(strings.TrimSpace(string(k[:r.CallSignWidth])))
		banner := strings.ToUpper(strings.TrimSpace(string(k[r.CallSignWidth:])))
		if slices.Contains(r.OperationalBanners, banner) {
			if _, ok := index[call]; !ok {
				index[call] = licensee
			}
		}
	}
	return index, nil
}

// licensees returns the licensees by call sign, downloading the extract
// when there is no copy or it is older than the refresh time, and reading
// it again when the copy changed.
func (p *ised) licensees(e *et.Event) (map[string]string, error) {
	r := loadRules()
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(p.dir, "baserad.zip")

	p.mu.Lock()
	defer p.mu.Unlock()
	if err := support.CachedDownload(e, r.DataURL, path, time.Duration(r.RefreshDays)*24*time.Hour,
		10*time.Minute, r.MaxBytes); err != nil {
		e.Session.Log().Debug("broadcasting extract not refreshed", "error", err.Error(), "plugin", p.name)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("no copy of the broadcasting extract")
	}
	if p.index != nil && fi.ModTime().UnixNano() == p.loadedAt {
		return p.index, nil
	}
	index, err := readIndex(path)
	if err != nil {
		return nil, err
	}
	p.index, p.loadedAt = index, fi.ModTime().UnixNano()
	return index, nil
}

func (h *licensee) check(e *et.Event) error {
	o, ok := e.Entity.Asset.(*oamorg.Organization)
	if !ok {
		return errors.New("failed to extract the Organization asset")
	}

	key := stationKey(o.Name)
	if key == "" {
		if key = stationKey(o.LegalName); key == "" {
			return nil
		}
	}

	since, err := support.TTLStartTime(e.Session.Config(),
		string(oam.Organization), string(oam.Organization), h.plugin.name)
	if err != nil {
		return err
	}
	src := &et.Source{Name: h.name, Confidence: h.plugin.source.Confidence}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, src, since) {
		return nil
	}

	index, err := h.plugin.licensees(e)
	if err != nil {
		e.Session.Log().Error("broadcasting extract could not be read", "error", err.Error(), "plugin", h.plugin.name)
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, src)
	if name, ok := index[key]; ok {
		_ = org.StoreLicensee(e, e.Entity, name, h.plugin.source, "station", key, "handler", h.name)
	}
	return nil
}
