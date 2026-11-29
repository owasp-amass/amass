// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/internal/semantics"
	"golang.org/x/time/rate"
)

// githubBudget is the engine's shared hourly budget of keyless GitHub API
// requests (semantics code_hosts.json github.requests_per_hour).
var githubBudget = sync.OnceValue(func() *rate.Limiter {
	n := semantics.CodeHostCatalog().GitHub.RequestsPerHour
	return rate.NewLimiter(rate.Every(time.Hour/time.Duration(n)), n)
})

// GitHubRequestAllowed reports whether the engine's shared hourly budget of
// keyless GitHub API requests has one left, and spends it. Every collector
// that asks GitHub's API draws on this one budget, first come first served.
func GitHubRequestAllowed() bool { return githubBudget().Allow() }
