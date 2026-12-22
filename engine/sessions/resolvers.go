// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"strings"

	"github.com/owasp-amass/amass/v5/config"
)

type dnsResolversCtxKey struct{}

// WithDNSResolvers attaches a defensive copy of the session's configured DNS
// resolver addresses to ctx so DNS plugins can honor per-session resolvers.
func WithDNSResolvers(ctx context.Context, resolvers []string) context.Context {
	cleaned := cleanResolvers(resolvers)
	if len(cleaned) == 0 {
		return ctx
	}
	return context.WithValue(ctx, dnsResolversCtxKey{}, cleaned)
}

// DNSResolversFromContext returns any DNS resolver addresses attached to ctx.
func DNSResolversFromContext(ctx context.Context) []string {
	if ctx == nil {
		return nil
	}
	addrs, ok := ctx.Value(dnsResolversCtxKey{}).([]string)
	if !ok || len(addrs) == 0 {
		return nil
	}
	cp := make([]string, len(addrs))
	copy(cp, addrs)
	return cp
}

// configuredDNSResolvers selects the DNS resolvers configured on cfg,
// preferring TrustedResolvers when specified and falling back to Resolvers.
func configuredDNSResolvers(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	if trusted := cleanResolvers(cfg.TrustedResolvers); len(trusted) > 0 {
		return trusted
	}
	return cleanResolvers(cfg.Resolvers)
}

func cleanResolvers(resolvers []string) []string {
	if len(resolvers) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(resolvers))
	out := make([]string, 0, len(resolvers))
	for _, r := range resolvers {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	return out
}
