// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"runtime"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"golang.org/x/time/rate"
)

// WaitLimit waits for a data source's rate limit, as lim.Wait does, and
// counts the wait for the session whose context ctx is, under the plugin
// function that waited, so the sessions' shares of each source can be
// compared.
func WaitLimit(ctx context.Context, lim *rate.Limiter) error {
	start := time.Now()
	err := lim.Wait(ctx)
	et.NetUsageFrom(ctx).Waited(pluginCaller(), time.Since(start))
	return err
}

// pluginCaller names the plugin function this package was called from, for
// what is counted by caller (a rate limit wait, a probe, a write that
// failed): the first caller outside this package under engine/plugins, such
// as "api.(*securityTrails).query", or "plugins.(*jarmPlugin).query" for
// one in the plugins package itself, and "unknown" without one.
func pluginCaller() string {
	pcs := make([]uintptr, 16)
	n := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		f, more := frames.Next()
		if strings.Contains(f.Function, "/engine/plugins/support.") {
			if !more {
				return "unknown"
			}
			continue
		}
		if i := strings.Index(f.Function, "/engine/plugins/"); i >= 0 {
			return f.Function[i+len("/engine/plugins/"):]
		}
		if i := strings.Index(f.Function, "/engine/plugins."); i >= 0 {
			return "plugins" + f.Function[i+len("/engine/plugins"):]
		}
		if !more {
			return "unknown"
		}
	}
}
