// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
)

// nodeInfo records the server software a host's NodeInfo documents name, as
// a nodeinfo_software fingerprint on the web service.
type nodeInfo struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	catalog semantics.NodeInfoFiles
}

// NewNodeInfo returns the plugin that reads NodeInfo documents.
func NewNodeInfo() et.Plugin {
	return &nodeInfo{
		name:   "NodeInfo",
		source: &et.Source{Name: "NodeInfo", Confidence: 90},
	}
}

func (n *nodeInfo) Name() string { return n.name }

func (n *nodeInfo) Start(r et.Registry) error {
	n.log = r.Log().WithGroup("plugin").With("name", n.name)
	n.catalog = semantics.WebFilesCatalog().NodeInfo

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       n,
		Name:         n.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.URL), string(oam.Identifier)},
		EventType:    oam.Service,
		Callback:     n.check,
	}); err != nil {
		return err
	}

	n.log.Info("Plugin started")
	return nil
}

func (n *nodeInfo) Stop() { n.log.Info("Plugin stopped") }

func (n *nodeInfo) check(e *et.Event) error {
	host, err := support.WebHostToCheck(e, oam.Identifier, n.source, n.name)
	if err != nil || host == "" {
		return err
	}
	ck := support.NewWebCheck(e, n.source)
	defer ck.Done()

	origin := "https://" + host
	body, err := support.ProbeBody(e, host, origin+n.catalog.Path, n.catalog.MaxBytes)
	ck.Saw(err)
	if err != nil {
		return nil
	}
	doc := nodeInfoSchemaLink(origin, body)
	if doc == "" {
		return nil
	}
	body, err = support.ProbeBody(e, host, doc, n.catalog.MaxBytes)
	ck.Saw(err)
	if err != nil {
		return nil
	}
	software := parseNodeInfo(body)
	if software == "" {
		return nil
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	support.StoreHostFile(ctx, e.Session, doc, host, n.source)
	cancel()
	support.StoreFingerprint(e, e.Entity, n.source, fingerprint.NodeInfoSoftware, software)
	return nil
}

var nodeInfoSchema = regexp.MustCompile(`^https?://nodeinfo\.diaspora\.software/ns/schema/\d+(\.\d+)*$`)

// nodeInfoSchemaLink returns the schema document a NodeInfo discovery
// document links, the last listed, when it is on the same origin, or "".
func nodeInfoSchemaLink(origin string, body []byte) string {
	var f struct {
		Links []struct {
			Rel  string `json:"rel"`
			Href string `json:"href"`
		} `json:"links"`
	}
	if json.Unmarshal(body, &f) != nil {
		return ""
	}
	base, err := url.Parse(origin + "/")
	if err != nil {
		return ""
	}
	var out string
	for _, l := range f.Links {
		ref, err := url.Parse(strings.TrimSpace(l.Href))
		if err != nil || !nodeInfoSchema.MatchString(strings.TrimSpace(l.Rel)) {
			continue
		}
		if u := base.ResolveReference(ref); u.Scheme == base.Scheme && strings.EqualFold(u.Host, base.Host) {
			out = u.String()
		}
	}
	return out
}

var softwareName = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// parseNodeInfo returns the server software a NodeInfo schema document
// names, as "<name>/<version>", or the name alone.
func parseNodeInfo(body []byte) string {
	var f struct {
		Software struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"software"`
	}
	if json.Unmarshal(body, &f) != nil {
		return ""
	}
	name := strings.ToLower(strings.TrimSpace(f.Software.Name))
	if !softwareName.MatchString(name) {
		return ""
	}
	if v := strings.TrimSpace(f.Software.Version); v != "" && len(v) <= 64 && !strings.ContainsAny(v, " /") {
		return name + "/" + v
	}
	return name
}
