// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewLunarCyber(t *testing.T) {
	plugin := NewLunarCyber()
	require.NotNil(t, plugin, "NewLunarCyber should not return nil")
	assert.Equal(t, "LunarCyber", plugin.Name(), "Plugin name should be LunarCyber")

	lc, ok := plugin.(*lunarCyber)
	require.True(t, ok, "Plugin should be of type *lunarCyber")
	require.NotNil(t, lc.source, "Plugin source should not be nil")
	assert.Equal(t, "LunarCyber", lc.source.Name)
	assert.Equal(t, 80, lc.source.Confidence)
	assert.NotNil(t, lc.rlimit, "Rate limiter should not be nil")
	assert.Equal(t, []string{"FQDN", "URL"}, lc.transforms)

	assert.NotPanics(t, func() {
		lc.Stop()
	})
}

func TestLunarCyberJSONParsingAndExtraction(t *testing.T) {
	mockJSON := `{
		"requestUuid": "074652baee6d1b971d9cb33bfbdf124372034b13",
		"domain": "example.com",
		"periodFrom": "2025-12-01",
		"periodTo": "2026-11-30",
		"status": "REPORT_READY",
		"report": {
			"domain": "example.com",
			"period": {"from": "2025-12-01", "to": "2026-11-30"},
			"summary": {
				"total_events": 1200,
				"infostealer_events": 200,
				"data_breach_events": 1000,
				"employee_events": 900,
				"client_events": 300,
				"first_seen": "2025-12-01",
				"last_seen": "2026-11-30"
			},
			"infostealer_summary": {
				"total_events": 200,
				"employee_events": 150,
				"client_events": 50,
				"malware_families_observed": 2,
				"events_with_os_context": 180,
				"first_seen": "2025-12-04",
				"last_seen": "2026-11-30"
			},
			"data_breach_summary": {
				"total_events": 1000,
				"employee_events": 750,
				"client_events": 250,
				"known_breach_sources_count": 12,
				"events_from_known_breach_sources": 600,
				"events_from_combolist_sources": 400,
				"first_seen": "2025-12-01",
				"last_seen": "2026-11-29"
			},
			"malware_family_breakdown": [
				{"family": "LummaC2", "events": 120},
				{"family": "Redline", "events": 80}
			],
			"os_breakdown": [
				{"os_family": "Windows 11", "infostealer_events": 140}
			],
			"antivirus_breakdown": [
				{"antivirus": "Windows Defender", "events": 95}
			],
			"service_classification_breakdown": [
				{"service": "Microsoft", "events": 300},
				{"service": "Citrix", "events": 25}
			],
			"top_login_urls": [
				{"url": "example.com", "events": 100},
				{"url": "sts.example.com", "events": 80},
				{"url": "https://sts.example.com", "events": 60},
				{"url": "https://sts.example.com/adfs/**/", "events": 40},
				{"url": "https://vpn.example.com/login", "events": 20},
				{"url": "sso.example.com/auth/*s", "events": 10}
			],
			"country_breakdown": [
				{"country": "United States", "events": 500}
			]
		}
	}`

	resp := parseLunarExposureResponse(mockJSON)
	require.NotNil(t, resp)
	assert.Equal(t, "REPORT_READY", resp.Status)
	require.NotNil(t, resp.Report)

	props := buildExposureProperties(resp.Report)
	propMap := make(map[string]string, len(props))
	for _, p := range props {
		propMap[p.PropertyName] = p.PropertyValue
	}

	assert.Equal(t, "total=1200 infostealer=200 data_breach=1000 employee=900 client=300 first_seen=2025-12-01 last_seen=2026-11-30", propMap["lunarcyber_exposure_summary"])
	assert.Equal(t, "total=200 families=2 os_context=180 first_seen=2025-12-04 last_seen=2026-11-30", propMap["lunarcyber_infostealer_events"])
	assert.Equal(t, "total=1000 known_sources=12 breach=600 combolist=400 first_seen=2025-12-01 last_seen=2026-11-29", propMap["lunarcyber_data_breach_events"])
	assert.Equal(t, "LummaC2 (120), Redline (80)", propMap["lunarcyber_malware_families"])
	assert.Equal(t, "Microsoft (300), Citrix (25)", propMap["lunarcyber_affected_services"])
	assert.Equal(t, "Windows 11 (140)", propMap["lunarcyber_infected_os"])
	assert.Equal(t, "Windows Defender (95)", propMap["lunarcyber_antivirus"])
	assert.Equal(t, "United States (500)", propMap["lunarcyber_countries"])

	fqdns := extractReportFQDNs("example.com", resp.Report)
	assert.ElementsMatch(t, []string{"sts.example.com", "vpn.example.com", "sso.example.com"}, fqdns)

	urls := extractReportURLs(resp.Report)
	rawURLs := make([]string, 0, len(urls))
	for _, u := range urls {
		rawURLs = append(rawURLs, u.Raw)
	}
	assert.ElementsMatch(t, []string{"https://sts.example.com", "https://vpn.example.com/login"}, rawURLs)
}

func TestLunarCyberEmptyOrInvalidResponses(t *testing.T) {
	assert.Nil(t, parseLunarExposureResponse(""))
	assert.Nil(t, parseLunarExposureResponse("not json"))
	assert.Nil(t, buildExposureProperties(nil))
	assert.Nil(t, buildExposureProperties(&lunarReport{}))
	assert.Empty(t, extractReportFQDNs("example.com", nil))
	assert.Empty(t, extractReportURLs(nil))
}
