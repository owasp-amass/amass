// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/screenshot"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// Screenshot is the image a browser took of a crawled page: the name of its
// file in the folder of screenshots, and when the file was written.
type Screenshot struct {
	File  string    `json:"file"`
	Taken time.Time `json:"taken,omitzero"`
}

// marked is a screenshot an asset's evidence names, and when the asset was
// marked with it.
type marked struct {
	file string
	at   time.Time
}

// screenshotsOf returns the screenshots an asset's evidence names, the one
// it was last marked with first: the values of its screenshot property that
// are a screenshot's file name.
func screenshotsOf(ev []graph.Evidence) []marked {
	var out []marked
	for _, v := range ev {
		data, err := json.Marshal(v.Property)
		if err != nil {
			continue
		}
		var p struct {
			Name  string `json:"property_name"`
			Value string `json:"property_value"`
		}
		if json.Unmarshal(data, &p) != nil || p.Name != semantics.ScreenshotProperty ||
			!semantics.ScreenshotFile(p.Value) {
			continue
		}
		at := v.CreatedAt
		if at.IsZero() {
			at = v.LastSeen
		}
		out = append(out, marked{file: p.Value, at: at})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].at.After(out[j].at) })
	return out
}

// screenshots returns the folder of screenshots, or "" when none is named.
func (e Explorer) screenshots() string {
	if e.Screenshots == nil {
		return ""
	}
	return e.Screenshots()
}

// screenshotIn returns the screenshot an asset was last marked with that
// the folder of screenshots holds, or nil.
func (e Explorer) screenshotIn(ev []graph.Evidence) *Screenshot {
	// most assets are marked with none, and the folder is then not asked
	shots := screenshotsOf(ev)
	if len(shots) == 0 {
		return nil
	}
	dir := e.screenshots()
	for _, m := range shots {
		if at, ok := screenshot.Taken(dir, m.file); ok {
			return &Screenshot{File: m.file, Taken: at}
		}
	}
	return nil
}

// OpenScreenshot opens the screenshot an asset was last marked with that the
// folder of screenshots holds, for the caller to read and close. The file is named by
// the asset's own evidence, never by the request. screenshot.ErrNone when
// the asset has none.
func (e Explorer) OpenScreenshot(ctx context.Context, id string) (*os.File, os.FileInfo, error) {
	dir := e.screenshots()
	if dir == "" || id == "" {
		return nil, nil, screenshot.ErrNone
	}
	ev, err := e.Graph.Evidence(ctx, id, MaxEvidence)
	if err != nil {
		return nil, nil, err
	}
	for _, m := range screenshotsOf(ev) {
		if f, info, err := screenshot.Open(dir, m.file); err == nil {
			return f, info, nil
		}
	}
	return nil, nil, screenshot.ErrNone
}
