// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"reflect"
	"testing"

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

func TestLoadTransformSettings(t *testing.T) {
	// Test with valid YAML input
	t.Run("valid YAML and settings", func(t *testing.T) {
		conf, err := prepareConfig(validYAML)
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if conf.Transformations["FQDN->DomainRecord"].Confidence != 50 {
			t.Errorf("Expected confidence to be set to global value")
		}
	})

	// Test with conflicting 'none' transformation
	t.Run("conflicting transformations - none after", func(t *testing.T) {
		_, err := prepareConfig(conflictingNoneYAML)
		if err == nil {
			t.Fatalf("Expected error due to conflicting 'none' transformation, got nil")
		}
	})

	// Test with conflicting 'none' transformation
	t.Run("conflicting transformations - none before", func(t *testing.T) {
		_, err := prepareConfig(conflictingNoneYAML2)
		if err == nil {
			t.Fatalf("Expected error due to conflicting 'none' transformation, got nil")
		}
	})

	// Test with invalid key format in YAML
	t.Run("invalid key format", func(t *testing.T) {
		_, err := prepareConfig(invalidKeyYAML)
		if err == nil {
			t.Fatalf("Expected error due to invalid key format, got nil")
		}
	})

	// Test with non-OAM compliant 'to' transformation
	t.Run("non-OAM compliant 'to' transformation", func(t *testing.T) {
		_, err := prepareConfig(nonOAMtoYAML)
		if err != nil {
			t.Fatalf("Unexpected error due to non-OAM compliant 'to' transformation")
		}
	})

	// Test with non-OAM compliant 'from' transformation
	t.Run("non-OAM compliant 'from' transformation", func(t *testing.T) {
		_, err := prepareConfig(nonOAMfromYAML)
		if err == nil {
			t.Fatalf("Expected error due to non-OAM compliant 'from' transformation, got nil")
		}
	})
}

func TestSplit(t *testing.T) {
	tests := []struct {
		name      string
		key       string
		expected  *Transformation
		expectErr bool
	}{
		{
			name:      "Valid key1",
			key:       "FQDN->IPAddress",
			expected:  &Transformation{From: "fqdn", To: "ipaddress"},
			expectErr: false,
		},
		{
			name:      "Valid key2",
			key:       "FQDN->IPAddress",
			expected:  &Transformation{From: "fqdn", To: "ipaddress"},
			expectErr: false,
		},
		{
			name:      "Invalid key delimiter",
			key:       "FQDN-IPAddress",
			expected:  nil,
			expectErr: true,
		},
		{
			name:      "Empty key",
			key:       "",
			expected:  nil,
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tf := &Transformation{}
			if tt.name == "Valid key1" {
				tf.From = "FQDN"
				tf.To = "IPAddress"
			}
			err := tf.Split(tt.key)
			if tt.expectErr {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
			} else {
				if err != nil {
					t.Errorf("Unexpected error: %v", err)
				}
				if tf.From != tt.expected.From || tf.To != tt.expected.To {
					t.Errorf("Expected From: %s, To: %s, got From: %s, To: %s", tt.expected.From, tt.expected.To, tf.From, tf.To)
				}
			}
		})
	}
}

func TestIsMatch(t *testing.T) {
	m := &Matches{
		to: map[string]match{
			"ipaddress":    {},
			"domainrecord": {},
			"rirorg":       {},
		},
	}
	m2 := &Matches{}

	tests := []struct {
		name     string
		to       string
		expected bool
	}{
		{
			name:     "Existing match",
			to:       "ipaddress",
			expected: true,
		},
		{
			name:     "Non-existing match",
			to:       "tls",
			expected: false,
		},
		{
			name:     "Empty match",
			to:       "",
			expected: false,
		},
		{
			name:     "Nil match",
			to:       "",
			expected: false,
		},
	}

	var result bool
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "Nil match" {
				result = m2.IsMatch(tt.to)
			} else {
				result = m.IsMatch(tt.to)
			}
			if result != tt.expected {
				t.Errorf("Expected %v, but got %v", tt.expected, result)
			}
		})
	}
}
func TestCheckTransformations(t *testing.T) {
	conf := NewConfig()
	conf.Transformations = map[string]*Transformation{
		"FQDN->IPAddress": {
			From:       "fqdn",
			To:         "ipaddress",
			Priority:   1,
			Confidence: 80,
		},
		"FQDN->DomainRecord": {
			From:     "fqdn",
			To:       "domainrecord",
			Priority: 2,
		},
		"FQDN->ALL": {
			From:    "fqdn",
			To:      "all",
			Exclude: []string{"tls", "fqdn", "rirorg"},
		},
		"DomainRecord->ALL": {
			From:    "domainrecord",
			To:      "all",
			Exclude: []string{"fqdn"},
		},
	}
	conf2 := NewConfig()
	conf2.Transformations = map[string]*Transformation{
		"FQDN->IPAddress": {
			From: "fqdn",
			To:   "ipaddress",
		},
	}

	tests := []struct {
		name       string
		from       string
		tos        []string
		expectErr  bool
		errMessage string
		expected   *Matches
	}{
		{
			name:      "Valid transformation",
			from:      "fqdn",
			tos:       []string{"ipaddress"},
			expectErr: false,
			expected: &Matches{
				to: map[string]match{
					"ipaddress": {
						confidence: 80,
					},
				},
			},
		},
		{
			name:       "No match",
			from:       "fqdn",
			tos:        []string{"rirorg"},
			expectErr:  true,
			errMessage: "zero transformation matches in the session config",
			expected:   &Matches{to: make(map[string]match)}},
		{
			name:      "Transformation to 'all'",
			from:      "fqdn",
			tos:       []string{"registrant", "rirorg"},
			expectErr: false,
			expected: &Matches{
				to: map[string]match{
					"registrant": {},
				},
			},
		},
		{
			name:       "Transformation with excluded targets",
			from:       "fqdn",
			tos:        []string{"fqdn", "tls"},
			expectErr:  true,
			errMessage: "zero transformation matches in the session config",
			expected:   &Matches{to: make(map[string]match)}},
		{
			name:       "No \"from\" matches with config",
			from:       "ip",
			tos:        []string{"tls", "rirorg"},
			expectErr:  true,
			errMessage: "zero transformation matches in the session config",
			expected:   &Matches{to: make(map[string]match)}},
		{
			name:       "No \"to\" matches with config",
			from:       "domainrecord",
			tos:        []string{"fqdn"},
			expectErr:  true,
			errMessage: "zero transformation matches in the session config",
			expected:   &Matches{to: make(map[string]match)}},
		{
			name:       "Nil \"to\" matches with config",
			from:       "fqdn",
			tos:        []string{"rirorg"},
			expectErr:  true,
			errMessage: "zero transformation matches in the session config",
			expected:   &Matches{to: make(map[string]match)}},
	}

	var err error
	var matches *Matches
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name != "Nil \"to\" matches with config" {
				matches, err = conf.CheckTransformations(tt.from, tt.tos...)
			} else {
				matches, err = conf2.CheckTransformations(tt.from, tt.tos...)
			}
			if tt.expectErr {
				if err == nil {
					t.Errorf("Expected error message '%s', got '%s'", tt.errMessage, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("Unexpected error: %v", err)
				}
			}
			if matches != nil && tt.expected != nil && !reflect.DeepEqual(matches.to, tt.expected.to) {
				t.Errorf("Expected matches: %v, but got: %v", tt.expected, matches)
			}
		})
	}
}

func TestMatches(t *testing.T) {
	conf := NewConfig()
	_ = yaml.Unmarshal(validttlYAML, conf)
	_ = conf.loadTransformSettings(conf)

	t.Run("Matching transformation", func(t *testing.T) {
		m, err := conf.CheckTransformations("FQDN", "IPAddress", "Netblock", "AlienVault", "SecurityTrails")
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if m.Len() != 4 {
			t.Fatalf("Expected 4 mathces, got %d", m.Len())
		}
		if m.TTL("IPAddress") != 770 {
			t.Errorf("Expected TTL of 770, got %d", m.TTL("IPAddress"))
		}
		if m.TTL("AlienVault") != 4320 {
			t.Errorf("Expected TTL of 4320, got %d", m.TTL("SecurityTrails"))
		}
		if m.TTL("SecurityTrails") != 69 {
			t.Errorf("Expected TTL of 69, got %d", m.TTL("SecurityTrails"))
		}
		if m.TTL("Netblock") != 69 {
			t.Errorf("Expected TTL of 69, got %d", m.TTL("Netblock"))
		}

		m, err = conf.CheckTransformations("IPAddress", "IPAddress", "Netblock")
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if m.TTL("Netblock") != 69 {
			t.Errorf("Expected TTL of 69, got %d", m.TTL("Netblock"))
		}
	})

	t.Run("No matching transformation", func(t *testing.T) {
		m, err := conf.CheckTransformations("IPAddress", "RIRORG")
		if err == nil {
			t.Fatalf("Expected error, got nil")
		}
		if m != nil {
			t.Fatalf("Expected 0 matches, got %d", m.Len())
		}
	})

	t.Run("Matching transformation - no default TTL", func(t *testing.T) {

		conf = NewConfig()
		if err := yaml.Unmarshal(validttlNoDefaultYAML, conf); err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		_ = conf.loadTransformSettings(conf)

		m, err := conf.CheckTransformations("FQDN", "IPAddress", "Netblock", "AlienVault", "SecurityTrails")
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}

		if m.Len() != 4 {
			t.Fatalf("Expected 4 mathces, got %d", m.Len())
		}

		if m.TTL("Netblock") != 1440 {
			t.Errorf("Expected TTL of 1440, got %d", m.TTL("Netblock"))
		}
	})

	t.Run("Invalid default TTL", func(t *testing.T) {
		nonvalid := [][]byte{nonvalidttlYAML, nonvalidttlYAML2, nonvalidttlYAML3}
		for _, y := range nonvalid {
			conf = NewConfig()
			// a value of the wrong type stops the file at decoding
			err := yaml.Unmarshal(y, conf)
			if err == nil {
				err = conf.loadTransformSettings(conf)
			}
			if err == nil {
				t.Fatal("Expected error, got nil when using " + string(y))
			}
		}
	})

}

// A named transformation's unset ttl and confidence are its ALL
// transformation's, not the defaults', and the result does not depend on the
// order the transformations are read in.
func TestNamedTransformationsInheritFromALL(t *testing.T) {
	for range 20 {
		conf, err := prepareConfig(validttlNoDefaultYAML)
		if err != nil {
			t.Fatal(err)
		}
		m, err := conf.CheckTransformations("FQDN", "IPAddress", "DomainRecord", "Netblock", "Service")
		if err != nil {
			t.Fatal(err)
		}
		for to, want := range map[string]int{"IPAddress": 770, "DomainRecord": 1000, "Netblock": 1440,
			"Service": 1000} {
			if got := m.TTL(to); got != want {
				t.Fatalf("%s ttl = %d, want %d", to, got, want)
			}
		}
		if got := conf.Transformations["FQDN->DomainRecord"].TTL; got != 1000 {
			t.Fatalf("the loaded FQDN->DomainRecord ttl = %d, want ALL's 1000", got)
		}
		// IPAddress has no ALL: its transformations take the defaults
		if got := conf.Transformations["IPAddress->FQDN"].TTL; got != 1440 {
			t.Fatalf("IPAddress->FQDN ttl = %d, want the default 1440", got)
		}
	}
}

// SetConfidence is the confidence the file sets itself: on FROM->TO, then on
// FROM->ALL, and never one the defaults filled in.
func TestSetConfidence(t *testing.T) {
	c, err := prepareConfig([]byte("transformations:\n  default:\n    confidence: 50\n  FQDN->ALL:\n" +
		"  FQDN->Keybase:\n  Identifier->ALL:\n    confidence: 90\n  Identifier->Keybase:\n" +
		"  Account->Keybase:\n    confidence: 70\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		from, to string
		want     int
	}{
		{"FQDN", "Keybase", 0},
		{"Identifier", "Keybase", 90},
		{"Identifier", "Bluesky", 90},
		{"Account", "Keybase", 70},
		{"Account", "Bluesky", 0},
	} {
		if got := c.SetConfidence(tc.from, tc.to); got != tc.want {
			t.Errorf("%s->%s: %d, want %d", tc.from, tc.to, got, tc.want)
		}
	}
	if m, _ := c.CheckTransformations("FQDN", "Keybase"); m == nil || m.Confidence("Keybase") != 50 {
		t.Error("an inherited confidence still applies to the transformation")
	}

	// it survives the trip to the engine
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var engine Config
	if err := json.Unmarshal(raw, &engine); err != nil {
		t.Fatal(err)
	}
	for k, tr := range engine.Transformations {
		_ = tr.Split(k)
	}
	if got := engine.SetConfidence("FQDN", "Keybase"); got != 0 {
		t.Errorf("the engine reads an inherited confidence as set: %d", got)
	}
}

// active: false names a plugin; on an asset type, ALL or the defaults it is
// refused.
func TestTransformationActive(t *testing.T) {
	conf, err := prepareConfig([]byte(`
transformations:
  Service->ALL:
  Service->Crawler:
    active: false
`))
	if err != nil {
		t.Fatalf("Service->Crawler active: false was refused: %v", err)
	}
	if tf := conf.Transformations["Service->Crawler"]; tf == nil || !tf.Inactive() {
		t.Errorf("Service->Crawler = %+v, want inactive", tf)
	}
	if conf.Transformations["Service->ALL"].Inactive() {
		t.Error("an unset active reads as inactive")
	}

	for _, y := range []string{
		"transformations:\n  Service->File:\n    active: false\n",
		"transformations:\n  Service->ALL:\n    active: false\n",
		"transformations:\n  default:\n    active: false\n  Service->ALL:\n",
	} {
		if _, err := prepareConfig([]byte(y)); err == nil {
			t.Errorf("accepted %q", y)
		}
	}
}
