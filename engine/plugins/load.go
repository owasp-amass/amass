// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package plugins

import (
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/adstxt"
	"github.com/owasp-amass/amass/v5/engine/plugins/api"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/aircraftregistry"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/aviato"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/census"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/censys"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/companieshouse"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/dbip"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/edgar"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/fcc"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/flighthistory"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/fofa"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/geofeed"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/gleif"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/ipeds"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/ipinfo"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/ipmap"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/irsbmf"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/ised"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/mnemonic"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/nominatim"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/ocds"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/opencage"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/osm"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/overture"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/peeringdb"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/photon"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/propublica"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/rdap"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/ror"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/schemaorg"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/shodan"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/ted"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/usaspending"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/usgrants"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/wikidata"
	"github.com/owasp-amass/amass/v5/engine/plugins/api/zoomeye"
	"github.com/owasp-amass/amass/v5/engine/plugins/archive"
	"github.com/owasp-amass/amass/v5/engine/plugins/attribution"
	"github.com/owasp-amass/amass/v5/engine/plugins/bimi"
	"github.com/owasp-amass/amass/v5/engine/plugins/bounty"
	"github.com/owasp-amass/amass/v5/engine/plugins/breach"
	"github.com/owasp-amass/amass/v5/engine/plugins/brute"
	"github.com/owasp-amass/amass/v5/engine/plugins/bucket"
	"github.com/owasp-amass/amass/v5/engine/plugins/cloud"
	"github.com/owasp-amass/amass/v5/engine/plugins/codehost"
	"github.com/owasp-amass/amass/v5/engine/plugins/crawl"
	"github.com/owasp-amass/amass/v5/engine/plugins/crowler"
	"github.com/owasp-amass/amass/v5/engine/plugins/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/documents"
	"github.com/owasp-amass/amass/v5/engine/plugins/enrich"
	"github.com/owasp-amass/amass/v5/engine/plugins/horizontals"
	"github.com/owasp-amass/amass/v5/engine/plugins/identity"
	"github.com/owasp-amass/amass/v5/engine/plugins/leaks"
	"github.com/owasp-amass/amass/v5/engine/plugins/lookalike"
	mtasts "github.com/owasp-amass/amass/v5/engine/plugins/mta_sts"
	"github.com/owasp-amass/amass/v5/engine/plugins/packages"
	"github.com/owasp-amass/amass/v5/engine/plugins/reputation"
	"github.com/owasp-amass/amass/v5/engine/plugins/routing"
	"github.com/owasp-amass/amass/v5/engine/plugins/scrape"
	securitytxt "github.com/owasp-amass/amass/v5/engine/plugins/security_txt"
	bannerp "github.com/owasp-amass/amass/v5/engine/plugins/service_discovery/banner_probes"
	dnssd "github.com/owasp-amass/amass/v5/engine/plugins/service_discovery/dns"
	hp "github.com/owasp-amass/amass/v5/engine/plugins/service_discovery/http_probes"
	ntlmp "github.com/owasp-amass/amass/v5/engine/plugins/service_discovery/ntlm_probes"
	sshp "github.com/owasp-amass/amass/v5/engine/plugins/service_discovery/ssh_probes"
	"github.com/owasp-amass/amass/v5/engine/plugins/software"
	"github.com/owasp-amass/amass/v5/engine/plugins/usernames"
	"github.com/owasp-amass/amass/v5/engine/plugins/webfiles"
	"github.com/owasp-amass/amass/v5/engine/plugins/whois"
	"github.com/owasp-amass/amass/v5/engine/plugins/whois/bgptools"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

var pluginNewFuncs = []func() et.Plugin{
	api.NewAnubis,
	api.NewCertSpotter,
	api.NewChaos,
	api.NewCrtsh,
	api.NewCrtshOrg,
	api.NewDNSRepo,
	api.NewHackerTarget,
	api.NewAlienVault,
	api.NewWhoisXMLAPI,
	api.NewLeakIX,
	api.NewProspeo,
	api.NewSecurityTrails,
	api.NewTeamCymru,
	api.NewURLScan,
	api.NewAppStore,
	api.NewVirusTotal,
	api.NewZetalytics,
	archive.NewWayback,
	archive.NewCommonCrawl,
	documents.NewDocuments,
	attribution.NewAttribution,
	aircraftregistry.NewAircraftRegistry,
	aviato.NewAviato,
	bgptools.NewBGPTools,
	bucket.NewBucketProbe,
	brute.NewFQDNAlterations,
	brute.NewFQDNBruteForcing,
	cloud.NewCloudRanges,
	codehost.NewGitHubOrganizations,
	codehost.NewGitLabGroups,
	dns.NewDNS,
	edgar.NewEDGAR,
	dnssd.NewDNSPlugin,
	enrich.NewBannerURLs,
	enrich.NewContacts,
	enrich.NewEmails,
	enrich.NewHeaderRefs,
	enrich.NewOnionLocation,
	enrich.NewPhoneDetails,
	enrich.NewTLSCerts,
	enrich.NewURLs,
	gleif.NewGLEIF,
	horizontals.NewHorizontals,
	hp.NewHTTPProbing,
	identity.NewIdentity,
	identity.NewMicrosoftIdentity,
	identity.NewOkta,
	leaks.NewLeaks,
	lookalike.NewLookalikes,
	mtasts.NewMTASTS,
	ocds.NewOCDS,
	osm.NewOpenStreetMap,
	census.NewCensus,
	nominatim.NewNominatim,
	photon.NewPhoton,
	opencage.NewOpenCage,
	overture.NewOvertureAddresses,
	dbip.NewDBIP,
	ipmap.NewIPmap,
	ipinfo.NewIPinfo,
	geofeed.NewGeofeed,
	overture.NewOverture,
	irsbmf.NewIRSBMF,
	companieshouse.NewCompaniesHouse,
	peeringdb.NewPeeringDB,
	propublica.NewProPublica,
	securitytxt.NewSecurityTxt,
	bimi.NewBIMI,
	adstxt.NewAdsTxt,
	webfiles.NewRobots,
	webfiles.NewAppAssociation,
	webfiles.NewCrossDomain,
	webfiles.NewManifest,
	webfiles.NewMatrix,
	webfiles.NewNodeInfo,
	webfiles.NewHumans,
	webfiles.NewStatusPage,
	webfiles.NewExposureChecks,
	crawl.NewCrawler,
	crowler.NewCROWler,
	bounty.NewBountyScopes,
	packages.NewMavenCentral,
	packages.NewNPM,
	packages.NewNuGet,
	packages.NewCratesIO,
	packages.NewRubyGems,
	packages.NewPackagist,
	sshp.NewSSHProbing,
	software.NewSoftware,
	bannerp.NewBannerProbing,
	ntlmp.NewNTLMProbing,
	rdap.NewRDAP,
	routing.NewRIPEstat,
	routing.NewRADb,
	wikidata.NewWikidata,
	ror.NewROR,
	schemaorg.NewSchemaOrg,
	shodan.NewShodan,
	censys.NewCensys,
	fofa.NewFOFA,
	zoomeye.NewZoomEye,
	scrape.NewDNSHistory,
	scrape.NewIPVerse,
	scrape.NewRapidDNS,
	ted.NewTED,
	usaspending.NewUSASpending,
	fcc.NewFCC,
	flighthistory.NewFlightAware,
	ised.NewISED,
	mnemonic.NewMnemonic,
	ipeds.NewIPEDS,
	usgrants.NewNSF,
	usgrants.NewNIH,
	usgrants.NewSBIR,
	whois.NewWHOIS,
	NewIPNetblock,
	NewJARMFingerprints,
	NewKnownFQDN,
}

// Each data source a catalog lists is its own plugin: the platforms the
// username checks ask, the breach-exposure sources and the reputation feed
// publishers.
func init() {
	pluginNewFuncs = append(pluginNewFuncs, usernames.Plugins()...)
	pluginNewFuncs = append(pluginNewFuncs, breach.Plugins()...)
	pluginNewFuncs = append(pluginNewFuncs, reputation.Plugins()...)
}

// KeyedSources returns the data sources that need credentials, by plugin
// name, with the credential fields each reads (et.CredentialedPlugin). The
// plugins are created but not started.
func KeyedSources() map[string][]string {
	out := map[string][]string{}
	for _, f := range pluginNewFuncs {
		if p, ok := f().(et.CredentialedPlugin); ok && len(p.CredentialFields()) > 0 {
			out[p.Name()] = p.CredentialFields()
		}
	}
	return out
}

// PluginNames returns the names of the engine's plugins, which include its
// data sources, sorted without regard to case. The plugins are created but
// not started.
func PluginNames() []string {
	var names []string
	for _, f := range pluginNewFuncs {
		if p := f(); p != nil && p.Name() != "" {
			names = append(names, p.Name())
		}
	}

	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return slices.Compact(names)
}

func LoadAndStartPlugins(r et.Registry) error {
	var started []et.Plugin

	for _, f := range pluginNewFuncs {
		if p := f(); p != nil {
			if err := p.Start(r); err != nil {
				stopPlugins(started)
				return err
			}

			started = append(started, p)
		}
	}

	return nil
}

func stopPlugins(started []et.Plugin) {
	for _, p := range started {
		p.Stop()
	}
}
