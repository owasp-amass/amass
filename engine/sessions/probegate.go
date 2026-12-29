// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	"github.com/owasp-amass/resolve/utils"
)

// The environment variables that set the engine's probe limits when its
// -probe-per-* flags are not given: how many active probes may be in flight
// at once to one registered domain, one host name and one IP address. 0
// leaves a level unlimited.
const (
	ProbePerDomainEnv  = "AMASS_PROBE_PER_DOMAIN"
	ProbePerNameEnv    = "AMASS_PROBE_PER_NAME"
	ProbePerAddressEnv = "AMASS_PROBE_PER_ADDRESS"
)

// The configuration options for the limits: in the configuration the engine
// is started with (-config) they set the engine's limits; in an
// enumeration's they lower the limits for its own probes, and cannot raise
// the engine's.
const (
	probePerDomainOption  = "probe_per_domain"
	probePerNameOption    = "probe_per_name"
	probePerAddressOption = "probe_per_address"
)

var (
	probeGateMu     sync.Mutex
	probeGate       *amassnet.ProbeGate
	probeGateLimits *amassnet.ProbeLimits
)

// SetProbeLimits sets the engine's probe limits, as the engine's flags give
// them; it takes effect for the gate made when the first session starts.
func SetProbeLimits(l amassnet.ProbeLimits) {
	probeGateMu.Lock()
	defer probeGateMu.Unlock()
	probeGateLimits = &l
}

// engineProbeGate returns the gate every session of the engine shares: the
// limits are on the probes leaving the engine's public address, whichever
// enumeration sends them. Its limits are SetProbeLimits's, else the
// environment's, else the defaults. An address that starts to count as
// silent is logged to log.
func engineProbeGate(log *slog.Logger) *amassnet.ProbeGate {
	probeGateMu.Lock()
	defer probeGateMu.Unlock()
	if probeGate == nil {
		limits := ProbeLimitsFromEnv(amassnet.DefaultProbeLimits, os.LookupEnv)
		if probeGateLimits != nil {
			limits = *probeGateLimits
		}
		probeGate = amassnet.NewProbeGate(limits, resolveProbeTarget, countProbeWait)
		if log != nil {
			l := log.WithGroup("plugin").With("name", "probe-gate")
			probeGate.OnSilent(func(addr string) {
				l.Info("address accepts connections but does not answer; its probes get short waits",
					"address", addr)
			})
		}
	}
	return probeGate
}

// sessionProbeGate returns a gate for one enumeration's own lower limits, the
// configuration's probe_per_* options, or nil when it sets none below the
// engine's.
func sessionProbeGate(cfg *config.Config, engine amassnet.ProbeLimits) *amassnet.ProbeGate {
	set := ProbeLimitsFromConfig(cfg, amassnet.ProbeLimits{})
	own := amassnet.ProbeLimits{
		PerDomain:  lowerLimit(set.PerDomain, engine.PerDomain),
		PerName:    lowerLimit(set.PerName, engine.PerName),
		PerAddress: lowerLimit(set.PerAddress, engine.PerAddress),
	}
	if own.IsZero() {
		return nil
	}
	return amassnet.NewProbeGate(own, nil, countProbeWait)
}

// lowerLimit returns the option when it is a limit below the engine's (an
// unlimited engine level counts as above any), else 0.
func lowerLimit(option, engine int) int {
	if option > 0 && (engine <= 0 || option < engine) {
		return option
	}
	return 0
}

// countProbeWait counts a probe's wait for the gate in its session's network
// use, as "probe gate <level>".
func countProbeWait(ctx context.Context, level string, d time.Duration) {
	et.NetUsageFrom(ctx).Waited("probe gate "+level, d)
}

// resolveProbeTarget returns a probed name's addresses through the
// resolvers of the session whose context ctx is, counted in its DNS use.
func resolveProbeTarget(ctx context.Context, name string) ([]netip.Addr, error) {
	resolvers := amassdns.ResolversFrom(ctx)
	if resolvers == nil {
		return nil, errors.New("no DNS resolvers are available")
	}
	usage := et.NetUsageFrom(ctx)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		start := time.Now()
		resp, err := resolvers.Exchange(ctx, utils.QueryMsg(name, qtype))
		if errors.Is(err, amassdns.ErrNoAnswer) {
			usage.DNSQuery(et.DNSNoAnswer, time.Since(start))
			continue
		}
		if err != nil || resp == nil || resp.Rcode != dns.RcodeSuccess {
			usage.DNSQuery(et.DNSFailed, time.Since(start))
			continue
		}
		var addrs []netip.Addr
		for _, rr := range utils.AnswersByType(resp, qtype) {
			var ip []byte
			switch r := rr.(type) {
			case *dns.A:
				ip = r.A
			case *dns.AAAA:
				ip = r.AAAA
			}
			if a, ok := netip.AddrFromSlice(ip); ok {
				addrs = append(addrs, a.Unmap())
			}
		}
		if len(addrs) == 0 {
			usage.DNSQuery(et.DNSNoRecord, time.Since(start))
			continue
		}
		usage.DNSQuery(et.DNSAnswered, time.Since(start))
		return addrs, nil
	}
	return nil, errors.New("no address records")
}

// ProbeLimitsFromConfig returns base with the limits the configuration's
// probe_per_* options set.
func ProbeLimitsFromConfig(cfg *config.Config, base amassnet.ProbeLimits) amassnet.ProbeLimits {
	base.PerDomain = optionMS(cfg, probePerDomainOption, base.PerDomain)
	base.PerName = optionMS(cfg, probePerNameOption, base.PerName)
	base.PerAddress = optionMS(cfg, probePerAddressOption, base.PerAddress)
	return base
}

// ProbeLimitsFromEnv returns base with the limits the environment sets, each
// left as it is when its variable is absent or not a whole number of at
// least 0.
func ProbeLimitsFromEnv(base amassnet.ProbeLimits, lookup func(string) (string, bool)) amassnet.ProbeLimits {
	l := base
	for env, field := range map[string]*int{ProbePerDomainEnv: &l.PerDomain, ProbePerNameEnv: &l.PerName,
		ProbePerAddressEnv: &l.PerAddress} {
		if v, ok := lookup(env); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				*field = n
			}
		}
	}
	return l
}
