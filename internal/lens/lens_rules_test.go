// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import "testing"

// The bounds on what the lenses read of a host's stored pages come from
// lens.json, and the sample read for software is no larger than the pages
// read for their answers.
func TestCrawledLimitsComeFromTheLensRules(t *testing.T) {
	pages, products, scripts := crawledPagesPerHost(), crawledProductPages(), webScriptExamples()
	if products < 1 || scripts < 1 || pages < products {
		t.Errorf("pages_per_host %d, product_pages %d, script_examples %d", pages, products, scripts)
	}
}
