// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/sessions"
	"github.com/owasp-amass/resolve/conn"
	"github.com/owasp-amass/resolve/pool"
	"github.com/owasp-amass/resolve/selectors"
	"github.com/owasp-amass/resolve/servers"
	"github.com/owasp-amass/resolve/types"
	"github.com/owasp-amass/resolve/utils"
	"github.com/owasp-amass/resolve/wildcards"
	"golang.org/x/net/publicsuffix"
)

var (
	ErrNameDoesNotExist     = errors.New("name does not exist")
	ErrNoRecordOfThisType   = errors.New("no record of this type")
	ErrFailedMaxDNSAttempts = errors.New("failed the maximum number of DNS attempts")
)

type baseline struct {
	address string
	qps     int
}

// baselineResolvers is a list of trusted public DNS resolvers.
var baselineResolvers = []baseline{
	{"8.8.8.8", 5}, // Google Primary
	//	{"8.8.4.4", 5},         // Google Secondary
	{"95.85.95.85", 2},     // Gcore DNS Primary
	{"2.56.220.2", 2},      // Gcore DNS Secondary
	{"76.76.2.0", 2},       // ControlD Primary
	{"76.76.10.0", 2},      // ControlD Secondary
	{"9.9.9.9", 2},         // Quad9 Primary
	{"149.112.112.112", 2}, // Quad9 Secondary
	{"208.67.222.222", 2},  // Cisco OpenDNS Home Primary
	{"208.67.220.220", 2},  // Cisco OpenDNS Home Secondary
	{"1.1.1.1", 3},         // Cloudflare Primary
	{"1.0.0.1", 3},         // Cloudflare Secondary
	{"185.228.168.9", 1},   // CleanBrowsing Primary
	{"185.228.169.9", 1},   // CleanBrowsing Secondary
	{"76.76.19.19", 1},     // Alternate DNS Primary
	{"76.223.122.150", 1},  // Alternate DNS Secondary
	{"94.140.14.14", 1},    // AdGuard DNS Primary
	{"94.140.15.15", 1},    // AdGuard DNS Secondary
	{"176.103.130.130", 1}, // AdGuard
	{"176.103.130.131", 1}, // AdGuard
	{"8.26.56.26", 1},      // Comodo Secure DNS Primary
	{"8.20.247.20", 1},     // Comodo Secure DNS Secondary
	{"205.171.3.65", 1},    // CenturyLink Level3 Primary
	{"205.171.2.65", 1},    // CenturyLink Level3 Secondary
	{"64.6.64.6", 1},       // Verisign DNS Primary
	{"64.6.65.6", 1},       // Verisign DNS Secondary
	{"209.244.0.3", 1},     // CenturyLink Level3
	{"209.244.0.4", 1},     // CenturyLink Level3
	{"149.112.121.10", 1},  // CIRA Canadian Shield Primary
	{"149.112.122.10", 1},  // CIRA Canadian Shield Secondary
	{"138.197.140.189", 1}, // OpenNIC Primary
	{"162.243.19.47", 1},   // OpenNIC Secondary
	{"216.87.84.211", 1},   // OpenNIC
	{"23.90.4.6", 1},       // OpenNIC
	{"216.146.35.35", 1},   // Oracle Dyn Primary
	{"216.146.36.36", 1},   // Oracle Dyn Secondary
	{"91.239.100.100", 1},  // UncensoredDNS Primary
	{"89.233.43.71", 1},    // UncensoredDNS Secondary
	{"77.88.8.8", 1},       // Yandex.DNS Primary
	{"77.88.8.1", 1},       // Yandex.DNS Secondary
	{"74.82.42.42", 1},     // Hurricane Electric Primary
	{"94.130.180.225", 1},  // DNS for Family Primary
	{"78.47.64.161", 1},    // DNS for Family Secondary
	{"80.80.80.80", 1},     // Freenom World Primary
	{"80.80.81.81", 1},     // Freenom World Secondary
	{"84.200.69.80", 1},    // DNS.WATCH Primary
	{"84.200.70.40", 1},    // DNS.WATCH Secondary
	{"156.154.70.5", 1},    // Neustar Primary
	{"156.157.71.5", 1},    // Neustar Secondary
	{"81.218.119.11", 1},   // GreenTeamDNS Primary
	{"209.88.198.133", 1},  // GreenTeamDNS Secondary
	{"37.235.1.177", 1},    // FreeDNS
	{"38.132.106.139", 1},  // CyberGhost
}

type resolverPool struct {
	pool     *pool.Pool
	detector *wildcards.Detector
}

var (
	trusted         *pool.Pool
	detector        *wildcards.Detector
	sessionPoolsMu  sync.Mutex
	sessionPools    = make(map[string]*resolverPool)
)

func PerformQuery(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	queryPool, queryDetector := resolversForContext(ctx)
	for i := 1; i <= 10; i++ {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := utils.QueryMsg(name, qtype)
		if qtype == dns.TypePTR {
			msg = utils.ReverseMsg(name)
		}

		if resp, err := dnsQuery(ctx, msg, queryPool); err == nil && resp != nil {
			if wildcardDetected(ctx, resp, queryDetector) {
				return nil, errors.New("wildcard detected")
			}
			if len(resp.Answer) > 0 {
				if rr := utils.AnswersByType(resp, qtype); len(rr) > 0 {
					return rr, nil
				}
			}
		} else if err == ErrNameDoesNotExist || err == ErrNoRecordOfThisType {
			return nil, err
		}
	}
	return nil, ErrFailedMaxDNSAttempts
}

func resolversForContext(ctx context.Context) (*pool.Pool, *wildcards.Detector) {
	addrs := sessions.DNSResolversFromContext(ctx)
	if len(addrs) == 0 {
		return trusted, detector
	}
	rp := getOrCreateResolverPool(addrs)
	return rp.pool, rp.detector
}

func getOrCreateResolverPool(addrs []string) *resolverPool {
	normalized := make([]string, len(addrs))
	copy(normalized, addrs)
	sort.Strings(normalized)
	key := strings.Join(normalized, ",")

	sessionPoolsMu.Lock()
	defer sessionPoolsMu.Unlock()

	if rp, ok := sessionPools[key]; ok {
		return rp
	}

	rp := newResolverPool(normalized)
	sessionPools[key] = rp
	return rp
}

func newResolverPool(addrs []string) *resolverPool {
	timeout := 250 * time.Millisecond
	cpus := runtime.NumCPU()

	var servs []types.Nameserver
	for _, addr := range addrs {
		servs = append(servs, servers.NewNameserver(addr))
	}

	// Use the first configured resolver for wildcard detection instead of a hardcoded public IP.
	wserv := servs[0]
	wconns := conn.New(cpus, selectors.NewSingle(timeout, wserv))
	wdet := wildcards.NewDetector(wserv, wconns, nil)

	sel := selectors.NewRoundRobin(timeout, servs...)
	conns := conn.New(cpus, sel)
	return &resolverPool{
		pool:     pool.New(0, sel, conns, nil),
		detector: wdet,
	}
}

func wildcardDetected(ctx context.Context, resp *dns.Msg, r *wildcards.Detector) bool {
	name := strings.ToLower(utils.RemoveLastDot(resp.Question[0].Name))

	if dom, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil && dom != "" {
		return r.WildcardDetected(ctx, resp, dom)
	}
	return false
}

func dnsQuery(ctx context.Context, msg *dns.Msg, r *pool.Pool) (*dns.Msg, error) {
	if resp, err := r.Exchange(ctx, msg); err != nil {
		return nil, err
	} else if resp.Rcode == dns.RcodeNameError {
		return nil, ErrNameDoesNotExist
	} else if resp.Rcode == dns.RcodeSuccess {
		if len(resp.Answer) == 0 {
			return nil, ErrNoRecordOfThisType
		}
		return resp, nil
	}
	return nil, errors.New("unexpected response")
}

func trustedResolvers() *pool.Pool {
	timeout := 250 * time.Millisecond
	cpus := runtime.NumCPU()
	// wildcard detector
	serv := servers.NewNameserver("8.8.4.4")
	wconns := conn.New(cpus, selectors.NewSingle(timeout, serv))
	detector = wildcards.NewDetector(serv, wconns, nil)
	// the server pool
	var servs []types.Nameserver
	for _, r := range baselineResolvers {
		servs = append(servs, servers.NewNameserver(r.address))
	}
	sel := selectors.NewRoundRobin(timeout, servs...)
	//sel := selectors.NewAuthoritative(timeout, servers.NewNameserver)
	conns := conn.New(cpus, sel)
	return pool.New(0, sel, conns, nil)
}
