// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package testpolicy

import (
	"path/filepath"
	"strings"
	"testing"
)

// replacedNames are names the Open Asset Model had before v1.0.0. Only the
// names that replaced them work, so nothing in the repository uses one.
var replacedNames = []string{"dmarc_reports_to", "report_endpoint", "program_page", "username_seed",
	"federated_with", `"identity_tenant"`, "--registrant-->", "--cloud_account-->", "StorageBucket", "oam_relations.yaml"}

func TestNoReplacedModelNames(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	walkRepository(t, root, func(rel string, data []byte) {
		// sources only: a binary or an export in the working tree may be older
		switch filepath.Ext(rel) {
		case ".go", ".json", ".yaml", ".js", ".html", ".md":
		default:
			return
		}
		if filepath.Dir(rel) == "." {
			return
		}
		for _, name := range replacedNames {
			if strings.Contains(string(data), name) {
				t.Errorf("%s names %s, which the Open Asset Model replaced", rel, name)
			}
		}
	})
}
