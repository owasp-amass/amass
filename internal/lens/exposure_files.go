// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// ExposureFiles is the exposure class of the paths the exposure checks found
// exposed (engine plugin Exposure-Checks).
const ExposureFiles = "exposed_files"

// exposedFiles notes each URL an exposure check found exposed on a host of
// the footprint (URL --domain--> FQDN), with the check's title, read with one
// value search per kind. A repository without value searches gives none.
func exposedFiles(ctx context.Context, g graph.Graph, owned map[string]graph.Asset, note func(string)) error {
	vs, ok := g.(ValueSearcher)
	if !ok {
		return nil
	}
	checks := semantics.ExposureChecksCatalog()
	for _, kind := range checks.Kinds() {
		found, _, err := vs.FindByTagValue(ctx, "URL", semantics.ExposureProperty, kind, false, 0)
		if errors.Is(err, ErrValueSearchUnsupported) {
			return nil
		} else if err != nil {
			return err
		}
		for _, u := range found {
			mine, err := onFootprintHost(ctx, g, owned, u)
			if err != nil {
				return err
			}
			if mine {
				note(fmt.Sprintf("%s (%s)", graph.AssetLabel(u), checks.Title(kind)))
			}
		}
	}
	return nil
}

// onFootprintHost reports whether a URL is in the footprint or joined to one
// of its host names.
func onFootprintHost(ctx context.Context, g graph.Graph, owned map[string]graph.Asset, u graph.Asset) (bool,
	error) {
	if _, ok := owned[u.ID]; ok {
		return true, nil
	}
	hosts, err := g.Edges(ctx, u.ID, "out", "domain", time.Time{})
	if err != nil {
		return false, err
	}
	for _, h := range hosts {
		if _, ok := owned[h.ToID]; ok {
			return true, nil
		}
	}
	return false, nil
}
