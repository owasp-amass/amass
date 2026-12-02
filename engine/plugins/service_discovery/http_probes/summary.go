// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http_probes

import "github.com/owasp-amass/amass/v5/engine/plugins/support"

// What came of one probe of a port, counted for the session's summary line.
const (
	probePage      = iota // a page was stored as a service
	probeRedirect         // a redirect to another site was stored
	probeNoAnswer         // no HTTP answer: closed, timed out, not HTTP
	probeInternal         // the address is inside the engine's own network
	probeNotStored        // an answer came and the service was not stored
	probeOutcomes
)

// probeKeys name each outcome in the summary line.
var probeKeys = []string{"pages", "redirects", "no_answer", "internal_address", "not_stored"}

// probeSummary renders a session's counts: one line when the session ends,
// so a run shows that HTTP probing ran and what the ports it tried gave.
func probeSummary(counts []int) (string, []any) {
	return "HTTP probes", support.CountAttrs(probeKeys, counts)
}
