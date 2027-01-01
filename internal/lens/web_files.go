// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/fingerprint"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// Web files (engine package webfiles): a host's app-association files carry
// the apps they declare as fingerprint Identifiers (android_app, android_cert,
// apple_app, apple_team) and the sites a Digital Asset Links file lets share
// the host's saved sign-ins (URL --shares_credentials--> FQDN), and its
// cross-domain policy files name the domains they let load the site's
// content (URL --allowed_origin--> FQDN). Each file is a URL joined to its
// host (URL --domain--> FQDN).

// appSignalFor maps an app-association fingerprint to the related-domain
// signal it supports. An app whose ID is in one of the organization's own
// namespaces (appNamespace) is strong evidence; any other app, such as a SaaS
// vendor's that every customer declares, is supporting.
func appSignalFor(idType, value string, ownDomains []string) (signalID, label string, ok bool) {
	switch idType {
	case fingerprint.AndroidApp, fingerprint.AppleApp:
		if ns := appNamespace(idType, value); ns != "" && withinAny(ns, ownDomains) {
			return SigSharedApp, "declares the same app, in the organization's namespace", true
		}
		return SigSharedVendorApp, "declares the same app", true
	case fingerprint.AndroidCert, fingerprint.AppleTeam:
		return SigSharedAppPublisher, "declares an app from the same developer account", true
	}
	return "", "", false
}

// appNamespace returns the registered domain an app ID names in reverse-DNS
// form: com.example.mobile is example.com's, and an Apple app ID
// is read without its team ID prefix (ABCDE12345.edu.example.app is
// example.edu's). It returns "" for an ID that names no registered domain.
func appNamespace(idType, value string) string {
	if idType == fingerprint.AppleApp {
		_, value, _ = strings.Cut(value, ".")
	}
	labels := strings.Split(strings.ToLower(value), ".")
	if len(labels) < 2 {
		return ""
	}
	slices.Reverse(labels)
	return graph.RegisteredDomain(strings.Join(labels, "."))
}

// webFilePivot reads the app-association and cross-domain policy files
// stored for the organization's own hosts: another domain declaring the same
// app or an app from the same developer account (within the shared-value
// cap), the sites an asset links file lets share the host's saved sign-ins,
// and the domains a policy file lets load the site's content. A host
// that is an alias into another registered domain, such as a SaaS platform's
// vanity name, serves the platform's files, not the organization's, and is
// skipped.
func webFilePivot(ctx context.Context, g graph.Graph, ownApexes, ownDomains []string, skips *hubSkips,
	add func(string, string, string, ...graph.WitnessEdge)) {
	c := semantics.WebFilesCatalog()
	appPaths := slices.Concat(c.AppAssociation.AndroidPaths, c.AppAssociation.ApplePaths, c.Manifest.Paths)
	seen := map[string]bool{}
	for _, apexID := range ownApexes {
		var hosts []graph.Asset
		for _, hostID := range apexHosts(ctx, g, apexID) {
			if host, err := g.GetAsset(ctx, hostID); err == nil && aliasTarget(ctx, g, host) == "" {
				hosts = append(hosts, host)
			}
		}
		lookUpFilesOn(ctx, g, hosts, slices.Concat(c.CrossDomain.Paths, appPaths))
		for _, host := range hosts {
			for _, file := range hostFiles(ctx, g, host, c.CrossDomain.Paths) {
				namedHosts(ctx, g, host, file, "allowed_origin", SigAllowedOrigin,
					"allowed by the cross-domain policy file", add)
			}
			for _, file := range hostFiles(ctx, g, host, c.AppAssociation.AndroidPaths) {
				namedHosts(ctx, g, host, file, "shares_credentials", SigSharedSignIn,
					"shares saved sign-ins with the organization's site", add)
			}
			for _, file := range hostFiles(ctx, g, host, appPaths) {
				declaredApps(ctx, g, file, ownDomains, seen, skips, add)
			}
		}
	}
}

// namedHosts adds, as signalID, the registered domain of each host a web file
// of host names under label: the domains a cross-domain policy file lets
// load the site's content, or the sites an asset links file lets share its
// saved sign-ins.
func namedHosts(ctx context.Context, g graph.Graph, host, file graph.Asset, label, signalID, text string,
	add func(string, string, string, ...graph.WitnessEdge)) {
	var hostW graph.WitnessEdge
	for _, h := range carrierHosts(ctx, g, file.ID) {
		if h.host.ID == host.ID {
			hostW = h.witness(graph.FQDNName(host))
		}
	}
	if hostW.EdgeID == "" {
		return
	}
	named, err := g.Edges(ctx, file.ID, "out", label, time.Time{})
	if err != nil {
		return
	}
	for _, oe := range named {
		o, err := g.GetAsset(ctx, oe.ToID)
		if err != nil {
			continue
		}
		name := graph.FQDNName(o)
		apex := graph.RegisteredDomain(name)
		if apex == "" {
			continue
		}
		namedW := graph.WitnessEdge{EdgeID: oe.ID, Label: label, RelationType: oe.Type,
			FromID: file.ID, FromType: "URL", ToID: oe.ToID, ToType: "FQDN", To: name}
		add(apex, signalID, text, hostW, namedW)
	}
}

// declaredApps adds the domains whose app-association files declare the same
// app, or an app from the same developer account, as one file of the
// organization's.
func declaredApps(ctx context.Context, g graph.Graph, file graph.Asset, ownDomains []string, seen map[string]bool,
	skips *hubSkips, add func(string, string, string, ...graph.WitnessEdge)) {
	fps, err := g.Edges(ctx, file.ID, "out", "fingerprint", time.Time{})
	if err != nil {
		return
	}
	for _, fe := range fps {
		ident, err := g.GetAsset(ctx, fe.ToID)
		if err != nil || seen[ident.ID] {
			continue
		}
		idType := graph.ContentString(ident, "id_type")
		value := graph.ContentString(ident, "id")
		signalID, label, ok := appSignalFor(idType, value, ownDomains)
		if !ok {
			continue
		}
		seen[ident.ID] = true
		ownW := graph.WitnessEdge{EdgeID: fe.ID, Label: "fingerprint", RelationType: fe.Type, FromID: file.ID,
			FromType: "URL", ToID: ident.ID, ToType: "Identifier", To: idType + ":" + value}
		fingerprintSiblings(ctx, g, file.ID, ident.ID, signalID, label+" "+value, ownW,
			signalHub(ctx, g, relatedHub(signalID), fingerprintSource(idType), "fingerprint "+idType, skips), nil, add)
	}
}
