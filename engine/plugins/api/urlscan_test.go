// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewURLScan(t *testing.T) {
	plugin := NewURLScan()
	require.NotNil(t, plugin, "NewURLScan should not return nil")
	assert.Equal(t, "URLScan", plugin.Name(), "Plugin name should be URLScan")

	us, ok := plugin.(*urlScan)
	require.True(t, ok, "Plugin should be of type *urlScan")
	require.NotNil(t, us.source, "Plugin source should not be nil")
	assert.Equal(t, "URLScan", us.source.Name)
	assert.Equal(t, 80, us.source.Confidence)
	assert.NotNil(t, us.rlimit, "Rate limiter should not be nil")

	assert.NotPanics(t, func() {
		us.Stop()
	})
}

func TestURLScanJSONParsing(t *testing.T) {
	mockJSON := `{
		"total": 2,
		"took": 12,
		"has_more": true,
		"results": [
			{
				"task": {"domain": "sub.example.com"},
				"page": {"domain": "*.Wildcard.Example.com"},
				"lists": {
					"domains": [
						"api.example.com",
						"sub.example.com",
						""
					]
				},
				"sort": [1764687186000, "0e37e828-a9d9-45c0-ac50-1ca579b86c72"]
			}
		]
	}`

	domains, cursor, hasMore, ok := parseURLScanResponse(mockJSON)
	assert.True(t, ok)
	assert.True(t, hasMore)
	assert.Equal(t, "1764687186000,0e37e828-a9d9-45c0-ac50-1ca579b86c72", cursor)
	assert.ElementsMatch(t, []string{
		"sub.example.com",
		"wildcard.example.com",
		"api.example.com",
	}, domains)
}

func TestURLScanEmptyOrInvalidJSON(t *testing.T) {
	domains, cursor, hasMore, ok := parseURLScanResponse("")
	assert.False(t, ok)
	assert.False(t, hasMore)
	assert.Empty(t, cursor)
	assert.Nil(t, domains)

	domains, cursor, hasMore, ok = parseURLScanResponse("not valid json")
	assert.False(t, ok)
	assert.False(t, hasMore)
	assert.Empty(t, cursor)
	assert.Nil(t, domains)
}
