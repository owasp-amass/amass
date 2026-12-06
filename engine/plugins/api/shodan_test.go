// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewShodan(t *testing.T) {
	plugin := NewShodan()
	require.NotNil(t, plugin, "NewShodan should not return nil")
	assert.Equal(t, "Shodan", plugin.Name(), "Plugin name should be Shodan")

	s, ok := plugin.(*shodan)
	require.True(t, ok, "Plugin should be of type *shodan")
	require.NotNil(t, s.source, "Plugin source should not be nil")
	assert.Equal(t, "Shodan", s.source.Name)
	assert.Equal(t, 80, s.source.Confidence)
	assert.NotNil(t, s.rlimit, "Rate limiter should not be nil")

	assert.NotPanics(t, func() {
		s.Stop()
	})
}

func TestShodanJSONParsing(t *testing.T) {
	mockJSON := `{
		"domain": "example.com",
		"more": true,
		"subdomains": [
			"www",
			"api",
			"mail.example.com",
			""
		],
		"data": [
			{
				"subdomain": "portal",
				"type": "A",
				"value": "93.184.216.34"
			},
			{
				"subdomain": "*.staging",
				"type": "CNAME",
				"value": "edge.example.com."
			},
			{
				"subdomain": "",
				"type": "NS",
				"value": "ns1.example.com"
			}
		]
	}`

	subs, more, ok := parseShodanDomainResponse("example.com", mockJSON)
	assert.True(t, ok)
	assert.True(t, more)
	assert.ElementsMatch(t, []string{
		"www.example.com",
		"api.example.com",
		"mail.example.com",
		"portal.example.com",
		"staging.example.com",
		"edge.example.com",
		"ns1.example.com",
	}, subs)
}

func TestShodanErrorOrInvalidResponses(t *testing.T) {
	errJSON := `{"error": "Invalid API key"}`
	subs, more, ok := parseShodanDomainResponse("example.com", errJSON)
	assert.False(t, ok)
	assert.False(t, more)
	assert.Nil(t, subs)

	subs, more, ok = parseShodanDomainResponse("example.com", "not valid json")
	assert.False(t, ok)
	assert.False(t, more)
	assert.Nil(t, subs)

	subs, more, ok = parseShodanDomainResponse("example.com", "")
	assert.False(t, ok)
	assert.False(t, more)
	assert.Nil(t, subs)
}
