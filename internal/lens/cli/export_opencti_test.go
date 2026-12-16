// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/opencti"
)

// A bundle may go to OpenCTI, and nothing else may.
func TestExportSTIXToOpenCTIRequest(t *testing.T) {
	if err := (exportRequest{operation: "export-stix"}).check(delivery{to: opencti.Name,
		format: export.FormatJSONL}); err != nil {
		t.Errorf("a bundle to OpenCTI was refused: %v", err)
	}
	if err := (exportRequest{operation: "export-findings"}).check(delivery{to: opencti.Name,
		format: export.FormatJSONL}); err == nil || !strings.Contains(err.Error(), "only amass export stix") {
		t.Errorf("findings to OpenCTI: %v", err)
	}
	if err := (exportRequest{operation: "export-stix"}).check(delivery{to: "splunk",
		format: export.FormatJSONL}); err == nil || !strings.Contains(err.Error(), "OpenCTI (-to opencti)") {
		t.Errorf("a bundle to a SIEM: %v", err)
	}
}

// OpenCTI is read from the configuration and its token from the store or
// the environment, never from a flag.
func TestOpenCTIPusher(t *testing.T) {
	cfg := config.NewConfig()
	none := func(string) (string, bool) { return "", false }
	if _, err := openctiPusher(cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "options.export.opencti lacks url") {
		t.Errorf("no settings: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"opencti": map[string]interface{}{"url": "https://opencti.acme.example"},
	}
	if _, err := openctiPusher(cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export OpenCTI apikey") {
		t.Errorf("no token: %v", err)
	}
	if _, err := openctiPusher(cfg, nil, none, []string{"AMASS_SECRET_OPENCTI_APIKEY=t"}); err != nil {
		t.Errorf("a token in the environment: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"opencti": map[string]interface{}{"url": "https://opencti.acme.example", "collection": "c1"},
	}
	if _, err := openctiPusher(cfg, nil, none, []string{"AMASS_SECRET_OPENCTI_APIKEY=t"}); err == nil ||
		!strings.Contains(err.Error(), "options.export.opencti accepts") {
		t.Errorf("a setting OpenCTI does not have: %v", err)
	}
}
