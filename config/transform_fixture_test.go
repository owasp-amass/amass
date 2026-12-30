// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"gopkg.in/yaml.v3"
)

// Mock YAML inputs for various test cases
var validYAML = []byte(`
options:
  confidence: 50 # default confidence level for all transformations unless otherwise specified

transformations:
  FQDN->IPAddress:
    priority: 1
    confidence: 80
  FQDN->DomainRecord:
    priority: 2
  FQDN->ALL: 
    exclude: [NetworkEndpoint,FQDN]
  IPAddress->IPAddress:
    priority: 1
    confidence: 80
  IPAddress->Netblock:
    priority: 2
  IPAddress->SocketAddress:
    # leaving both priority and confidence out

`)

var conflictingNoneYAML = []byte(`
options:
  confidence: 50

transformations:
  FQDN->IPAddress:
    priority: 1
    confidence: 80
  FQDN->none:
    priority: 2
  FQDN->ALL: 
    exclude: [TLS,FQDN]
  IPAddress->IPAddress:
    priority: 1
    confidence: 80
  IPAddress->Netblock:
    priority: 2
  IPAddress->TLS:
    # leaving both priority and confidence out
`)

var conflictingNoneYAML2 = []byte(`
options:
  confidence: 50

transformations:
  FQDN->none:
    priority: 2
  FQDN->IPAddress:
    priority: 1
    confidence: 80
  FQDN->ALL: 
    exclude: [TLS,FQDN]
  IPAddress->IPAddress:
    priority: 1
    confidence: 80
  IPAddress->Netblock:
    priority: 2
  IPAddress->TLS:
    # leaving both priority and confidence out
`)

var invalidKeyYAML = []byte(`
options:
  confidence: 50

transformations:
  FQDN-IPAddress:
    priority: 1
`)

var nonOAMtoYAML = []byte(`
options:
  confidence: 50 # default confidence level for all transformations unless otherwise specified

transformations:
  FQDN->IPAddress:
    priority: 1
    confidence: 80
  FQDN->Amass:
    priority: 2
  FQDN->ALL: 
    exclude: [RIRORG,FQDN]
`)

var nonOAMfromYAML = []byte(`
options:
  confidence: 50 # default confidence level for all transformations unless otherwise specified

transformations:
  FQDN->IPAddress:
    priority: 1
    confidence: 80
  Amass->DomainRecord:
    priority: 2
  FQDN->ALL: 
    exclude: [RIRORG,FQDN]
`)

var validttlYAML = []byte(`
options:
  confidence: 50 # default confidence level for all transformations unless otherwise specified

transformations:
  default:
    ttl: 69 # default is 1440
    confidence: 50 # default is 50
    priority: 5 # default global priority is 5 (assuming its 1-10)
  FQDN->IPAddress:
    priority: 1
    confidence: 80
    ttl: 770
  FQDN->DomainRecord:
    priority: 2
  # a data source's own TTL is its transformation's
  FQDN->AlienVault:
    ttl: 4320
  FQDN->ALL: 
    exclude: [TLS,FQDN]
  IPAddress->FQDN:
    priority: 1
    confidence: 80
  IPAddress->DomainRecord:
    priority: 2
  IPAddress->Netblock:
    # leaving both priority and confidence out
`)

/*
this blob Makes sure that the default is set as 1440 and that the FQDN->IPAddress has a ttl of 770 even if
Even if the FQDN->ALL has a ttl of 1000
*/
var validttlNoDefaultYAML = []byte(`
transformations:
  FQDN->IPAddress:
    priority: 1
    ttl: 770
  FQDN->DomainRecord:
    priority: 2
  FQDN->Netblock:
    ttl: 1440
  FQDN->ALL:
    ttl: 1000
    exclude: [TLS,FQDN]
  IPAddress->FQDN:
    priority: 1
  IPAddress->DomainRecord:
    priority: 2
    confidence: 80
  IPAddress->Netblock:
    # leaving both priority and confidence out
`)

var nonvalidttlYAML = []byte(`
transformations:
  default:
    ttl: hello # default is 1440
    confidence: 50 # default is 50
    priority: 5 # default global priority is 5 (assuming its 1-10)
`)

var nonvalidttlYAML2 = []byte(`
transformations:
  default:
    ttl: 1440 # default is 1440
    confidence: 50 # default is 50
    priority: hello # default global priority is 5 (assuming its 1-10)
`)

var nonvalidttlYAML3 = []byte(`
transformations:
  default:
    ttl: 1440 # default is 1440
    confidence: hello # default is 50
    priority: 5 # default global priority is 5 (assuming its 1-10)
`)

// Utility function to unmarshal YAML and load transformation settings
func prepareConfig(yamlInput []byte) (*Config, error) {
	conf := NewConfig()
	err := yaml.Unmarshal(yamlInput, conf)
	if err != nil {
		return nil, err
	}
	err = conf.loadTransformSettings(conf)
	return conf, err
}
