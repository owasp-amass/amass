// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/awsauth"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/inventory/cloudflare"
	"github.com/owasp-amass/amass/v5/internal/inventory/route53"
	"github.com/owasp-amass/asset-db/repository"
)

// inventorySource is what amass reconcile reads an inventory from with
// -from: a system of record, or an account that is only read.
type inventorySource interface {
	// label is the source's name as it is written.
	label() string
	// read reads what the source holds, to reconcile with. It only
	// reads.
	read(ctx context.Context) (inventory.File, error)
}

// sourceNotes is a source that has something to say of what it read,
// such as what it left out.
type sourceNotes interface {
	notes() []string
}

// accountMaker makes an account source from its settings in the
// configuration, its stored credentials and the environment.
type accountMaker func(settings map[string]string, secret secretOf, lookup func(string) (string, bool)) (
	inventorySource, error)

// Names of the DNS providers' accounts in -from, and of their settings in
// the configuration (options.export.<name>).
const (
	route53Name    = "route53"
	cloudflareName = "cloudflare"
	azureDNSName   = "azure-dns"
	googleDNSName  = "google-dns"
)

// accountSources are the accounts an inventory is read from, by name.
// Nothing is put into them: they are only read.
var accountSources = map[string]accountMaker{
	route53Name:    newRoute53Source,
	cloudflareName: newCloudflareSource,
	azureDNSName:   newAzureDNSSource,
	googleDNSName:  newGoogleDNSSource,
}

// accountSettings are the settings each account takes: the zones read,
// by name, separated by commas (all it holds when none are named), and
// where the zones are kept when a key does not say.
var accountSettings = map[string][]string{
	route53Name:    {"zones"},
	cloudflareName: {"zones"},
	azureDNSName:   {"tenant", "subscription", "zones"},
	googleDNSName:  {"project", "zones"},
}

// knownAccount reports whether name names an account that is read.
func knownAccount(name string) bool {
	_, ok := accountSources[name]
	return ok
}

// knownSource reports whether -from may name name.
func knownSource(name string) bool {
	return knownSystem(name) || knownAccount(name)
}

// sourceNames lists what -from may name.
func sourceNames() []string {
	names := systemNames()
	for name := range accountSources {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// newAccountSource makes the account named, from the configuration's
// options.export.<name> and its credentials.
func newAccountSource(name string, cfg *config.Config, repo repository.Repository,
	lookup func(string) (string, bool), environ []string) (inventorySource, error) {
	maker, ok := accountSources[name]
	if !ok {
		return nil, fmt.Errorf("%q is not an account an inventory is read from", name)
	}
	settings := cfg.ExportSettings(name)
	if err := checkSettings(name, settings, accountSettings[name]); err != nil {
		return nil, err
	}
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	return maker(settings, secret, lookup)
}

// zoneList is the zones a setting names.
func zoneList(settings map[string]string) []string {
	var out []string
	for _, z := range strings.Split(settings["zones"], ",") {
		if z = strings.TrimSpace(z); z != "" {
			out = append(out, z)
		}
	}
	return out
}

// route53Source is the public hosted zones of a Route 53 account.
type route53Source struct {
	api interface {
		Read(context.Context, []string) (*route53.Snapshot, error)
	}
	zones   []string
	private int
}

// route53Secret is the name a Route 53 access key is stored under: amass
// secrets set -set export Route53 apikey <ID> and secret <secret>.
const route53Secret = "Route53"

// newRoute53Source makes the source from the stored access key or, when
// none is stored, the one the AWS tools' environment variables hold.
func newRoute53Source(settings map[string]string, secret secretOf, lookup func(string) (string, bool)) (
	inventorySource, error) {
	var key awsauth.Credentials
	var err error
	if key.AccessKeyID, err = secret(route53Secret, "apikey"); err != nil {
		return nil, err
	}
	if key.SecretAccessKey, err = secret(route53Secret, "secret"); err != nil {
		return nil, err
	}
	if !key.Complete() {
		key = awsauth.FromEnvironment(lookup)
	}
	client, err := route53.New(key)
	if err != nil {
		return nil, err
	}
	return &route53Source{api: client, zones: zoneList(settings)}, nil
}

func (s *route53Source) label() string { return "Route 53" }

func (s *route53Source) read(ctx context.Context) (inventory.File, error) {
	snap, err := s.api.Read(ctx, s.zones)
	if err != nil {
		return inventory.File{}, err
	}
	s.private = snap.Private
	zones := make([]string, len(snap.Zones))
	for i, z := range snap.Zones {
		zones[i] = z.Name
	}
	var records []inventory.Record
	for _, r := range snap.Records {
		records = append(records, valueRecords(r.Name, r.Type, r.Values, r.Alias != "")...)
	}
	return inventory.ZoneInventory(zones, records)
}

func (s *route53Source) notes() []string {
	if s.private == 0 {
		return nil
	}
	return []string{fmt.Sprintf("%d private hosted zones are left out: they answer only inside a network", s.private)}
}

// cloudflareSource is the zones a Cloudflare API token can see.
type cloudflareSource struct {
	api interface {
		Read(context.Context, []string) (*cloudflare.Snapshot, error)
	}
	zones   []string
	proxied int
}

// cloudflareSecret is the name a Cloudflare API token is stored under:
// amass secrets set -set export Cloudflare apikey <token>.
const cloudflareSecret = "Cloudflare"

func newCloudflareSource(settings map[string]string, secret secretOf, _ func(string) (string, bool)) (
	inventorySource, error) {
	token, err := secret(cloudflareSecret, "apikey")
	if err != nil {
		return nil, err
	}
	client, err := cloudflare.New(token)
	if err != nil {
		return nil, err
	}
	return &cloudflareSource{api: client, zones: zoneList(settings)}, nil
}

func (s *cloudflareSource) label() string { return "Cloudflare" }

func (s *cloudflareSource) read(ctx context.Context) (inventory.File, error) {
	snap, err := s.api.Read(ctx, s.zones)
	if err != nil {
		return inventory.File{}, err
	}
	zones := make([]string, len(snap.Zones))
	for i, z := range snap.Zones {
		zones[i] = z.Name
	}
	s.proxied = 0
	records := make([]inventory.Record, 0, len(snap.Records))
	for _, r := range snap.Records {
		// a proxied record is answered with Cloudflare's addresses: its
		// content is the origin, which is not published
		if r.Proxied && (r.Type == "A" || r.Type == "AAAA") {
			s.proxied++
		}
		records = append(records, inventory.Record{Name: r.Name, Type: r.Type, Value: r.Content, Hidden: r.Proxied})
	}
	return inventory.ZoneInventory(zones, records)
}

func (s *cloudflareSource) notes() []string {
	if s.proxied == 0 {
		return nil
	}
	return []string{fmt.Sprintf("%d proxied records are compared by name alone: Cloudflare answers for them with "+
		"its own addresses, and their origins are not published", s.proxied)}
}
