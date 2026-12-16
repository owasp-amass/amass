// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/inventory/azure"
	"github.com/owasp-amass/amass/v5/internal/inventory/ec2"
	"github.com/owasp-amass/amass/v5/internal/semantics/cloudranges"
)

// azureFile is where the made-up download page links to.
const azureFile = "https://download.microsoft.com/download/0/1/ServiceTags_Public_20261214.json"

// fakeRanges stands for the providers' published lists: in AWS's, the
// subject's 203.0.113.0/24 is an EC2 range and the CDN's 151.101.0.0/16
// a CloudFront one; in Azure's, the same /24 is AzureCloud's and one of
// its addresses a shared front's.
func fakeRanges(t *testing.T) {
	t.Helper()
	feed := func(key string) string {
		p, _ := cloudranges.ProviderByKey(key)
		return p.Feeds[0].URL
	}
	was := fetchRanges
	t.Cleanup(func() { fetchRanges = was })
	fetchRanges = func(_ context.Context, address string) ([]byte, error) {
		switch address {
		case feed("aws"):
			return []byte(`{"prefixes":[
{"ip_prefix":"203.0.113.0/24","region":"us-east-1","service":"AMAZON"},
{"ip_prefix":"203.0.113.0/24","region":"us-east-1","service":"EC2"},
{"ip_prefix":"151.101.0.0/16","region":"GLOBAL","service":"CLOUDFRONT"}],"ipv6_prefixes":[]}`), nil
		case feed("azure"):
			return []byte(`<a href="` + azureFile + `">download</a>`), nil
		case azureFile:
			return []byte(`{"values":[
{"name":"AzureCloud.eastus","properties":{"region":"eastus","systemService":"","addressPrefixes":["203.0.113.0/24"]}},
{"name":"AzureFrontDoor.Frontend","properties":{"region":"","systemService":"AzureFrontDoor","addressPrefixes":["203.0.113.11/32"]}}]}`), nil
		}
		return nil, errors.New("not reachable")
	}
}

// A name that points at an address of the provider's customer ranges
// that the account does not hold is reported as dangling; an address
// the account holds, or a CDN's, is not.
func TestReconcileDanglingFromAWS(t *testing.T) {
	fakeRanges(t)
	api := &fakeEC2API{found: []ec2.Address{{Address: "203.0.113.12", Region: "us-east-1", Kind: ec2.KindInterface,
		Attached: true}}}
	records, summary := reconcileWith(t, awsIPsName, &awsIPsSource{api: api})
	if !strings.Contains(summary, "Dangling: 1 addresses") {
		t.Errorf("summary:\n%s", summary)
	}
	want := `"difference":"unknown_to_inventory","reason":"dangling_address","kind":"address","asset":"203.0.113.11"`
	if !strings.Contains(records, want) || !strings.Contains(records, `"amass":"portal.owasp.org"`) ||
		!strings.Contains(records, "Amazon Web Services us-east-1 EC2") || strings.Contains(records, `"asset":"151.101.1.1"`) {
		t.Errorf("records:\n%s", records)
	}
}

// An address in a range a shared front of Azure's answers from is not
// one an account holds, so it is never dangling.
func TestReconcileDanglingLeavesOutSharedFronts(t *testing.T) {
	fakeRanges(t)
	api := &fakeAzureIPsAPI{found: azure.PublicAddresses{Addresses: []azure.PublicIP{{Address: "203.0.113.12",
		Attached: true}}}}
	records, summary := reconcileWith(t, azureIPsName, &azureIPsSource{api: api})
	if !strings.Contains(summary, "Dangling: 0 addresses") || strings.Contains(records, "dangling_address") {
		t.Errorf("summary:\n%s\nrecords:\n%s", summary, records)
	}
}

// When the ranges cannot be read the comparison still stands, and says
// the check was not made.
func TestReconcileDanglingWithoutRanges(t *testing.T) {
	was := fetchRanges
	t.Cleanup(func() { fetchRanges = was })
	fetchRanges = func(context.Context, string) ([]byte, error) { return nil, errors.New("offline") }
	api := &fakeEC2API{found: []ec2.Address{{Address: "203.0.113.77", Attached: true}}}
	records, summary := reconcileWith(t, awsIPsName, &awsIPsSource{api: api})
	if !strings.Contains(summary, "The dangling check was not made") || !strings.Contains(summary, "offline") ||
		!strings.Contains(records, `"asset":"203.0.113.77"`) {
		t.Errorf("summary:\n%s\nrecords:\n%s", summary, records)
	}
	// a DNS account's zones are not an account of addresses
	if _, ok := any(&route53Source{}).(rangedSource); ok {
		t.Error("the zones of an account were checked for dangling addresses")
	}
}
