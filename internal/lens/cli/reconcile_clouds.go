// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/inventory/azure"
	"github.com/owasp-amass/amass/v5/internal/inventory/gcloud"
)

// azureDNSSecret is the name an Azure application's credentials are
// stored under: amass secrets set -set export AzureDNS username (the
// client ID) and secret (the client secret).
const azureDNSSecret = "AzureDNS"

// azureDNSSource is the public DNS zones of an Azure subscription.
type azureDNSSource struct {
	api interface {
		Read(context.Context, []string) (*azure.Snapshot, error)
	}
	zones []string
}

// newAzureDNSSource makes the source from the directory and subscription
// the settings name and the application's stored credentials.
func newAzureDNSSource(settings map[string]string, secret secretOf, _ func(string) (string, bool)) (
	inventorySource, error) {
	client, err := azureClient(settings, secret)
	if err != nil {
		return nil, err
	}
	return &azureDNSSource{api: client, zones: zoneList(settings)}, nil
}

// azureClient signs in to the subscription the settings name with the
// application's stored credentials, which the zones and the addresses
// share.
func azureClient(settings map[string]string, secret secretOf) (*azure.Client, error) {
	a := azure.Account{Tenant: settings["tenant"], Subscription: settings["subscription"]}
	var err error
	if a.ClientID, err = secret(azureDNSSecret, "username"); err != nil {
		return nil, err
	}
	if a.ClientSecret, err = secret(azureDNSSecret, "secret"); err != nil {
		return nil, err
	}
	return azure.New(a)
}

func (s *azureDNSSource) label() string { return "Azure DNS" }

func (s *azureDNSSource) read(ctx context.Context) (inventory.File, error) {
	snap, err := s.api.Read(ctx, s.zones)
	if err != nil {
		return inventory.File{}, err
	}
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

// googleDNSSecret is the name a Google Cloud service account's JSON key
// is stored under: amass secrets set -set export GoogleDNS secret.
const googleDNSSecret = "GoogleDNS"

// envGoogleCredentials names the key file the Google Cloud tools read.
const envGoogleCredentials = "GOOGLE_APPLICATION_CREDENTIALS"

// googleDNSSource is the public managed zones of a Google Cloud project.
type googleDNSSource struct {
	api interface {
		Read(context.Context, []string) (*gcloud.Snapshot, error)
	}
	zones   []string
	private int
}

// newGoogleDNSSource makes the source from the stored JSON key or, when
// none is stored, the key file GOOGLE_APPLICATION_CREDENTIALS names, for
// the project the settings name or else the key's own.
func newGoogleDNSSource(settings map[string]string, secret secretOf, lookup func(string) (string, bool)) (
	inventorySource, error) {
	client, err := googleClient(settings, secret, lookup, gcloud.DNSScope)
	if err != nil {
		return nil, err
	}
	return &googleDNSSource{api: client, zones: zoneList(settings)}, nil
}

// googleClient signs in with the stored JSON key or, when none is
// stored, the key file GOOGLE_APPLICATION_CREDENTIALS names, for the
// project the settings name and a read-only scope.
func googleClient(settings map[string]string, secret secretOf, lookup func(string) (string, bool),
	scope string) (*gcloud.Client, error) {
	data, err := secret(googleDNSSecret, "secret")
	if err != nil {
		return nil, err
	}
	raw := []byte(data)
	if strings.TrimSpace(data) == "" {
		path, _ := lookup(envGoogleCredentials)
		if path = strings.TrimSpace(path); path == "" {
			return nil, fmt.Errorf("google cloud is not set up: store a service account's JSON key with amass "+
				"secrets set -set export %s secret, or name its file in %s", googleDNSSecret, envGoogleCredentials)
		}
		if raw, err = os.ReadFile(path); err != nil {
			return nil, fmt.Errorf("google cloud: the key file %s names: %w", envGoogleCredentials, err)
		}
	}
	key, err := gcloud.ParseKey(raw)
	if err != nil {
		return nil, err
	}
	return gcloud.New(key, settings["project"], scope)
}

func (s *googleDNSSource) label() string { return "Google Cloud DNS" }

func (s *googleDNSSource) read(ctx context.Context) (inventory.File, error) {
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
		records = append(records, valueRecords(r.Name, r.Type, r.Values, false)...)
	}
	return inventory.ZoneInventory(zones, records)
}

func (s *googleDNSSource) notes() []string {
	if s.private == 0 {
		return nil
	}
	return []string{fmt.Sprintf("%d private zones are left out: they answer only inside a network", s.private)}
}

// valueRecords are a record set's records, one for each value. A set
// with no values, or an alias, is its name alone: what an alias answers
// with is the resource's, which the account does not list.
func valueRecords(name, typ string, values []string, alias bool) []inventory.Record {
	if alias || len(values) == 0 {
		return []inventory.Record{{Name: name, Type: typ, Hidden: true}}
	}
	out := make([]inventory.Record, len(values))
	for i, v := range values {
		out[i] = inventory.Record{Name: name, Type: typ, Value: v}
	}
	return out
}
