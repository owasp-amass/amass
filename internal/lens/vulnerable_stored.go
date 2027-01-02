// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/vuln"
)

// StoredVulnerability is a vulnerability stored on a service or on the
// product a service runs (an OAM VulnProperty), as another tool or a
// contribution recorded it, rather than matched from the local data. Score,
// Severity and KEV come from the local data when it holds the ID.
type StoredVulnerability struct {
	ID          string  `json:"id"`
	Description string  `json:"description,omitempty"`
	Reference   string  `json:"reference,omitempty"`
	ReportedBy  string  `json:"reported_by,omitempty"`
	DataSource  string  `json:"data_source,omitempty"`
	AssetID     string  `json:"asset_id"`
	AssetType   string  `json:"asset_type"`
	Asset       string  `json:"asset"`
	Endpoint    string  `json:"endpoint,omitempty"`
	ServiceID   string  `json:"service_id,omitempty"`
	Score       float64 `json:"score,omitempty"`
	Severity    string  `json:"severity,omitempty"`
	KEV         bool    `json:"kev,omitempty"`
}

// maxStoredVulnReads bounds the evidence read for one asset's stored
// vulnerabilities.
const maxStoredVulnReads = 200

// storedVulnerabilities reads the vulnerabilities stored on each service and
// on the products stored for it, once per asset.
func storedVulnerabilities(ctx context.Context, g graph.Graph, services []ExposedService, data *vuln.Data) (
	[]StoredVulnerability, int) {
	var out []StoredVulnerability
	reads := 0
	seen := map[string]bool{}
	read := func(a graph.Asset, s ExposedService) {
		if a.ID == "" || seen[a.ID] {
			return
		}
		seen[a.ID] = true
		ev, err := g.Evidence(ctx, a.ID, maxStoredVulnReads)
		reads++
		if err != nil {
			return
		}
		for _, e := range ev {
			if e.Kind != "VulnProperty" {
				continue
			}
			raw, err := json.Marshal(e.Property)
			if err != nil {
				continue
			}
			var p struct {
				ID          string `json:"id"`
				Description string `json:"description"`
				ReportedBy  string `json:"reported_by"`
				Reference   string `json:"reference"`
				DataSource  string `json:"data_source"`
			}
			if json.Unmarshal(raw, &p) != nil || strings.TrimSpace(p.ID) == "" {
				continue
			}
			v := StoredVulnerability{ID: strings.TrimSpace(p.ID), Description: p.Description, Reference: p.Reference,
				ReportedBy: p.ReportedBy, DataSource: p.DataSource, AssetID: a.ID, AssetType: a.Type,
				Asset: graph.AssetLabel(a), ServiceID: s.Service.ID}
			if v.DataSource == "" {
				v.DataSource = e.Collector
			}
			if len(s.Endpoints) > 0 {
				v.Endpoint = s.Endpoints[0]
			}
			v.Score, v.Severity, v.KEV = cveFacts(data, v.ID)
			out = append(out, v)
		}
	}
	for _, s := range services {
		read(s.Service, s)
		for _, p := range s.stored {
			read(p, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		return out[i].Score > out[j].Score
	})
	return out, reads
}

// cveFacts is what the local data says of a CVE: its score and severity,
// and whether CISA lists it as exploited.
func cveFacts(data *vuln.Data, id string) (float64, string, bool) {
	if data == nil {
		return 0, "", false
	}
	_, kev := data.KEV[id]
	for _, p := range data.Products {
		if p == nil {
			continue
		}
		if c, ok := p.CVEs[id]; ok && c != nil {
			return c.Score, c.Severity, kev
		}
	}
	return 0, "", kev
}
