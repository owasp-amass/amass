// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewC99(t *testing.T) {
	plugin := NewC99()
	require.NotNil(t, plugin, "NewC99 should not return nil")
	assert.Equal(t, "C99", plugin.Name(), "Plugin name should be C99")

	c, ok := plugin.(*c99)
	require.True(t, ok, "Plugin should be of type *c99")
	require.NotNil(t, c.source, "Plugin source should not be nil")
	assert.Equal(t, "C99", c.source.Name)
	assert.Equal(t, 80, c.source.Confidence)
	assert.NotNil(t, c.rlimit, "Rate limiter should not be nil")

	assert.NotPanics(t, func() {
		c.Stop()
	})
}

func TestC99JSONParsing(t *testing.T) {
	mockJSON := `{
		"success": true,
		"subdomains": [
			{"subdomain": "api.example.com", "ip": "192.0.2.1", "cloudflare": "no"},
			{"subdomain": "*.wildcard.example.com", "ip": "192.0.2.2", "cloudflare": "yes"},
			{"subdomain": "portal", "ip": "192.0.2.3", "cloudflare": "no"},
			{"subdomain": "API.EXAMPLE.COM", "ip": "192.0.2.1", "cloudflare": "no"},
			{"subdomain": "", "ip": "", "cloudflare": "no"}
		]
	}`

	subs, ok := parseC99Subdomains("example.com", mockJSON)
	assert.True(t, ok)
	assert.ElementsMatch(t, []string{
		"api.example.com",
		"wildcard.example.com",
		"portal.example.com",
	}, subs)
}

func TestC99ErrorOrInvalidResponses(t *testing.T) {
	failureJSON := `{"success": false, "error": "Invalid API key."}`
	subs, ok := parseC99Subdomains("example.com", failureJSON)
	assert.False(t, ok)
	assert.Nil(t, subs)

	subs, ok = parseC99Subdomains("example.com", "not valid json")
	assert.False(t, ok)
	assert.Nil(t, subs)

	subs, ok = parseC99Subdomains("example.com", "")
	assert.False(t, ok)
	assert.Nil(t, subs)
}
