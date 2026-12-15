// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/awsauth"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/inventory/azure"
	"github.com/owasp-amass/amass/v5/internal/inventory/ec2"
	"github.com/owasp-amass/amass/v5/internal/inventory/gcloud"
)

// Names of the cloud accounts' public addresses in -from, and of their
// settings in the configuration (options.export.<name>). Each signs in
// as the same account's DNS zones do.
const (
	awsIPsName    = "aws-ips"
	azureIPsName  = "azure-ips"
	googleIPsName = "google-ips"
)

// idleNote says how many addresses an account holds that nothing uses.
func idleNote(n int, what string) []string {
	if n == 0 {
		return nil
	}
	return []string{fmt.Sprintf("%d %s are held and attached to nothing: they are compared, and could be released",
		n, what)}
}

// awsIPsSource is the public addresses of an AWS account.
type awsIPsSource struct {
	api interface {
		Read(context.Context, []string) ([]ec2.Address, error)
	}
	regions []string
	idle    int
}

// newAWSIPsSource makes the source from the access key Route 53 is read
// with: the stored one, or else the AWS tools' environment variables.
func newAWSIPsSource(settings map[string]string, secret secretOf, lookup func(string) (string, bool)) (
	inventorySource, error) {
	key, err := awsKey(secret, lookup)
	if err != nil {
		return nil, err
	}
	client, err := ec2.New(key)
	if err != nil {
		return nil, err
	}
	var regions []string
	for _, r := range strings.Split(settings["regions"], ",") {
		if r = strings.TrimSpace(r); r != "" {
			regions = append(regions, r)
		}
	}
	return &awsIPsSource{api: client, regions: regions}, nil
}

// awsKey is the stored access key or, when none is stored, the one the
// AWS tools' environment variables hold.
func awsKey(secret secretOf, lookup func(string) (string, bool)) (awsauth.Credentials, error) {
	var key awsauth.Credentials
	var err error
	if key.AccessKeyID, err = secret(route53Secret, "apikey"); err != nil {
		return key, err
	}
	if key.SecretAccessKey, err = secret(route53Secret, "secret"); err != nil {
		return key, err
	}
	if !key.Complete() {
		key = awsauth.FromEnvironment(lookup)
	}
	return key, nil
}

func (s *awsIPsSource) label() string { return "AWS public addresses" }

func (s *awsIPsSource) read(ctx context.Context) (inventory.File, error) {
	found, err := s.api.Read(ctx, s.regions)
	if err != nil {
		return inventory.File{}, err
	}
	s.idle = 0
	addresses := make([]string, 0, len(found))
	for _, a := range found {
		if !a.Attached {
			s.idle++
		}
		addresses = append(addresses, a.Address)
	}
	return inventory.AddressInventory(addresses, nil)
}

func (s *awsIPsSource) notes() []string { return idleNote(s.idle, "Elastic IPs") }

// azureIPsSource is the public addresses and prefixes of an Azure
// subscription.
type azureIPsSource struct {
	api interface {
		Addresses(context.Context) (*azure.PublicAddresses, error)
	}
	idle, unassigned int
}

func newAzureIPsSource(settings map[string]string, secret secretOf, _ func(string) (string, bool)) (
	inventorySource, error) {
	client, err := azureClient(settings, secret)
	if err != nil {
		return nil, err
	}
	return &azureIPsSource{api: client}, nil
}

func (s *azureIPsSource) label() string { return "Azure public addresses" }

func (s *azureIPsSource) read(ctx context.Context) (inventory.File, error) {
	found, err := s.api.Addresses(ctx)
	if err != nil {
		return inventory.File{}, err
	}
	s.idle, s.unassigned = 0, 0
	var addresses []string
	for _, a := range found.Addresses {
		switch {
		case a.Address == "":
			// a dynamic address is given one only when it is attached
			s.unassigned++
			continue
		case !a.Attached:
			s.idle++
		}
		addresses = append(addresses, a.Address)
	}
	return inventory.AddressInventory(addresses, found.Prefixes)
}

func (s *azureIPsSource) notes() []string {
	notes := idleNote(s.idle, "public IP addresses")
	if s.unassigned > 0 {
		notes = append(notes, fmt.Sprintf("%d public IP addresses have no address yet: a dynamic one is given "+
			"one when it is attached", s.unassigned))
	}
	return notes
}

// googleIPsSource is the external addresses of a Google Cloud project.
type googleIPsSource struct {
	api interface {
		Addresses(context.Context) ([]gcloud.ExternalIP, error)
	}
	idle int
}

func newGoogleIPsSource(settings map[string]string, secret secretOf, lookup func(string) (string, bool)) (
	inventorySource, error) {
	client, err := googleClient(settings, secret, lookup, gcloud.ComputeScope)
	if err != nil {
		return nil, err
	}
	return &googleIPsSource{api: client}, nil
}

func (s *googleIPsSource) label() string { return "Google Cloud external addresses" }

func (s *googleIPsSource) read(ctx context.Context) (inventory.File, error) {
	found, err := s.api.Addresses(ctx)
	if err != nil {
		return inventory.File{}, err
	}
	s.idle = 0
	addresses := make([]string, 0, len(found))
	for _, a := range found {
		if !a.Attached {
			s.idle++
		}
		addresses = append(addresses, a.Address)
	}
	return inventory.AddressInventory(addresses, nil)
}

func (s *googleIPsSource) notes() []string { return idleNote(s.idle, "reserved external addresses") }
