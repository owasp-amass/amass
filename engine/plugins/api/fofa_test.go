// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewFOFA(t *testing.T) {
	plugin := NewFOFA()
	require.NotNil(t, plugin, "NewFOFA should not return nil")
	assert.Equal(t, "FOFA", plugin.Name(), "Plugin name should be FOFA")

	f, ok := plugin.(*fofa)
	require.True(t, ok, "Plugin should be of type *fofa")
	require.NotNil(t, f.source, "Plugin source should not be nil")
	assert.Equal(t, "FOFA", f.source.Name)
	assert.Equal(t, 80, f.source.Confidence)
	assert.NotNil(t, f.rlimit, "Rate limiter should not be nil")

	assert.NotPanics(t, func() {
		f.Stop()
	})
}

func TestFOFAJSONParsingSingleFieldStrings(t *testing.T) {
	mockJSON := `{
		"error": false,
		"size": 150,
		"page": 1,
		"results": [
			"https://api.example.com:8443",
			"portal.example.com:443",
			"*.CDN.Example.com",
			"192.0.2.10:80",
			"https://API.example.com/login",
			""
		]
	}`

	domains, count, total, ok := parseFOFAResponse(mockJSON)
	assert.True(t, ok)
	assert.Equal(t, 6, count)
	assert.Equal(t, 150, total)
	assert.ElementsMatch(t, []string{
		"api.example.com",
		"portal.example.com",
		"cdn.example.com",
	}, domains)
}

func TestFOFAJSONParsingRowArrays(t *testing.T) {
	mockJSON := `{
		"error": false,
		"total": 2,
		"page": 1,
		"results": [
			["https://app.example.com:443", "192.0.2.1", 443],
			["mail.example.com", "192.0.2.2", 25]
		]
	}`

	domains, count, total, ok := parseFOFAResponse(mockJSON)
	assert.True(t, ok)
	assert.Equal(t, 2, count)
	assert.Equal(t, 2, total)
	assert.ElementsMatch(t, []string{
		"app.example.com",
		"mail.example.com",
	}, domains)
}

func TestFOFAErrorOrInvalidResponses(t *testing.T) {
	errJSON := `{"error": true, "errmsg": "[-700] Account Invalid"}`
	domains, count, total, ok := parseFOFAResponse(errJSON)
	assert.False(t, ok)
	assert.Zero(t, count)
	assert.Zero(t, total)
	assert.Nil(t, domains)

	domains, _, _, ok = parseFOFAResponse("not valid json")
	assert.False(t, ok)
	assert.Nil(t, domains)

	domains, _, _, ok = parseFOFAResponse("")
	assert.False(t, ok)
	assert.Nil(t, domains)
}
