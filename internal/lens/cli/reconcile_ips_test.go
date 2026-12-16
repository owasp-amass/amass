// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/inventory/azure"
	"github.com/owasp-amass/amass/v5/internal/inventory/ec2"
	"github.com/owasp-amass/amass/v5/internal/inventory/gcloud"
)

type fakeEC2API struct {
	found []ec2.Address
	asked []string
}

func (f *fakeEC2API) Read(_ context.Context, regions []string) ([]ec2.Address, error) {
	f.asked = regions
	return f.found, nil
}

type fakeAzureIPsAPI struct{ found azure.PublicAddresses }

func (f *fakeAzureIPsAPI) Addresses(context.Context) (*azure.PublicAddresses, error) {
	return &f.found, nil
}

type fakeGoogleIPsAPI struct{ found []gcloud.ExternalIP }

func (f *fakeGoogleIPsAPI) Addresses(context.Context) ([]gcloud.ExternalIP, error) {
	return f.found, nil
}

// An account's public addresses are compared as addresses: one Amass
// holds for the subject agrees, and one it never stored is not seen,
// wherever it is. An address held and attached to nothing is counted.
func TestReconcileFromAWSIPs(t *testing.T) {
	fakeRanges(t)
	api := &fakeEC2API{found: []ec2.Address{
		{Address: "203.0.113.11", Region: "us-east-1", Kind: ec2.KindInterface, Attached: true},
		{Address: "203.0.113.77", Region: "us-east-1", Kind: ec2.KindElasticIP},
		{Address: "192.0.2.50", Region: "eu-west-1", Kind: ec2.KindInterface, Attached: true},
	}}
	records, summary := reconcileWith(t, awsIPsName, &awsIPsSource{api: api, regions: []string{"us-east-1"}})
	if len(api.asked) != 1 || api.asked[0] != "us-east-1" {
		t.Errorf("the regions setting was not passed on: %v", api.asked)
	}
	if !strings.Contains(summary, "Compared AWS public addresses with what Amass holds for owasp.org") ||
		!strings.Contains(summary, "1 Elastic IPs are held and attached to nothing") {
		t.Errorf("summary:\n%s", summary)
	}
	// an address outside the subject's networks is still the account's
	if !strings.Contains(records, `"kind":"address","asset":"203.0.113.77"`) ||
		!strings.Contains(records, `"kind":"address","asset":"192.0.2.50"`) ||
		strings.Contains(records, `"asset":"203.0.113.11"`) {
		t.Errorf("records:\n%s", records)
	}
}

func TestReconcileFromAzureIPs(t *testing.T) {
	fakeRanges(t)
	api := &fakeAzureIPsAPI{found: azure.PublicAddresses{
		Addresses: []azure.PublicIP{{Name: "web", Address: "203.0.113.11", Attached: true}, {Name: "new"}},
		Prefixes:  []string{"203.0.113.64/28"},
	}}
	records, summary := reconcileWith(t, azureIPsName, &azureIPsSource{api: api})
	if !strings.Contains(summary, "Compared Azure public addresses") ||
		!strings.Contains(summary, "1 public IP addresses have no address yet") {
		t.Errorf("summary:\n%s", summary)
	}
	if !strings.Contains(records, `"kind":"network","asset":"203.0.113.64/28"`) {
		t.Errorf("records:\n%s", records)
	}
}

func TestReconcileFromGoogleIPs(t *testing.T) {
	fakeRanges(t)
	api := &fakeGoogleIPsAPI{found: []gcloud.ExternalIP{
		{Address: "203.0.113.11", Kind: gcloud.KindInstance, Attached: true},
		{Address: "203.0.113.78", Kind: gcloud.KindReserved},
	}}
	records, summary := reconcileWith(t, googleIPsName, &googleIPsSource{api: api})
	if !strings.Contains(summary, "Compared Google Cloud external addresses") ||
		!strings.Contains(summary, "1 reserved external addresses are held and attached to nothing") {
		t.Errorf("summary:\n%s", summary)
	}
	if !strings.Contains(records, `"kind":"address","asset":"203.0.113.78"`) {
		t.Errorf("records:\n%s", records)
	}
}

// The address sources sign in as their DNS zones do, and take their own
// settings.
func TestAddressSourcesSetUp(t *testing.T) {
	none := func(string, string) (string, error) { return "", nil }
	noEnv := func(string) (string, bool) { return "", false }
	if _, err := newAWSIPsSource(nil, none, noEnv); err == nil || !strings.Contains(err.Error(), "Route53 apikey") {
		t.Errorf("AWS with no key: %v", err)
	}
	env := map[string]string{"AWS_ACCESS_KEY_ID": "AKIDEXAMPLE", "AWS_SECRET_ACCESS_KEY": "s"}
	made, err := newAWSIPsSource(map[string]string{"regions": "us-east-1, eu-west-1"}, none,
		func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil || strings.Join(made.(*awsIPsSource).regions, "|") != "us-east-1|eu-west-1" {
		t.Errorf("AWS from the environment: %v", err)
	}
	if _, err := newAzureIPsSource(map[string]string{"tenant": "t"}, none, noEnv); err == nil ||
		!strings.Contains(err.Error(), "AzureDNS username") {
		t.Errorf("Azure with nothing stored: %v", err)
	}
	if _, err := newGoogleIPsSource(nil, none, noEnv); err == nil ||
		!strings.Contains(err.Error(), "GOOGLE_APPLICATION_CREDENTIALS") {
		t.Errorf("Google with no key: %v", err)
	}
	for name, settings := range map[string]map[string]string{
		awsIPsName: {"zones": "x"}, azureIPsName: {"zones": "x"}, googleIPsName: {"regions": "x"},
	} {
		if err := checkSettings(name, settings, accountSettings[name]); err == nil {
			t.Errorf("%s took a setting it does not have", name)
		}
	}
	if !knownSource(awsIPsName) || !knownSource(azureIPsName) || !knownSource(googleIPsName) {
		t.Error("-from does not name the address sources")
	}
}
