// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/miekg/dns"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	"github.com/owasp-amass/resolve/utils"
	"golang.org/x/net/publicsuffix"
)

var (
	ErrNameDoesNotExist     = errors.New("name does not exist")
	ErrNoRecordOfThisType   = errors.New("no record of this type")
	ErrFailedMaxDNSAttempts = errors.New("failed the maximum number of DNS attempts")
)

// queryAttempts is how many times PerformQuery asks a question that fails.
// Each attempt goes to the next resolver in the pool and waits a second for
// its answer (amassdns), so a name no resolver answers for is given up on in
// about the time it took when the wait was a quarter of that and the
// attempts were ten.
const queryAttempts = 5

// PerformQuery asks the session's resolvers for name's records of qtype,
// up to queryAttempts times. The resolvers are the pool ctx carries
// (amassdns.WithResolvers), or the engine's default pool. Each query is
// counted for the session whose context ctx is (et.NetUsage), so the
// sessions' shares of the resolvers can be compared.
func PerformQuery(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	return performQuery(ctx, name, qtype, true)
}

// PerformQueryNoWildcard is PerformQuery without wildcard suppression, for a
// name obtained from an authoritative DNS record (a CNAME target). Wildcard
// suppression exists to discard brute-forced or altered names that resolve only
// because their zone serves a wildcard; a name DNS handed us in a record is
// real, so its records are returned even when the zone wildcards.
func PerformQueryNoWildcard(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	return performQuery(ctx, name, qtype, false)
}

func performQuery(ctx context.Context, name string, qtype uint16, checkWildcard bool) ([]dns.RR, error) {
	resolvers := amassdns.ResolversFrom(ctx)
	if resolvers == nil {
		return nil, errors.New("no DNS resolvers are available")
	}

	for i := 1; i <= queryAttempts; i++ {
		msg := utils.QueryMsg(name, qtype)
		if qtype == dns.TypePTR {
			msg = utils.ReverseMsg(name)
		}

		resp, err := countedQuery(ctx, msg, resolvers)
		if err == nil && resp != nil {
			if checkWildcard && wildcardDetected(ctx, resp, resolvers) {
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

// existsAttempts is how many times NameExists asks a question that fails.
const existsAttempts = 3

// NameExists reports whether DNS answers for the name with an address or an
// alias. It asks the session's resolvers as PerformQuery does, and a name
// that only a wildcard answers for does not exist. It is the question to ask
// of a guessed name before it is stored: a name that does not exist costs
// one query, as does nearly every name that exists.
func NameExists(ctx context.Context, name string) bool {
	resolvers := amassdns.ResolversFrom(ctx)
	if resolvers == nil {
		return false
	}

	// a resolver gives a name's alias with its answer for an address, so the
	// last question is only reached by a name that has neither address
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
		var resp *dns.Msg
		var err error
		for i := 0; i < existsAttempts && ctx.Err() == nil; i++ {
			resp, err = countedQuery(ctx, utils.QueryMsg(name, qtype), resolvers)
			if err == nil || err == ErrNameDoesNotExist || err == ErrNoRecordOfThisType {
				break
			}
		}

		// an alias of a name that does not exist is itself a name that exists
		dangling := err == ErrNameDoesNotExist && resp != nil && len(resp.Answer) > 0
		if resp != nil && (err == nil || dangling) {
			return !wildcardDetected(ctx, resp, resolvers)
		}
		if err != ErrNoRecordOfThisType {
			return false
		}
	}
	return false
}

// countedQuery asks one question and counts it, with its outcome and the
// time it took, for the session whose context ctx is.
func countedQuery(ctx context.Context, msg *dns.Msg, r *amassdns.Resolvers) (*dns.Msg, error) {
	start := time.Now()
	resp, err := dnsQuery(ctx, msg, r)

	usage := et.NetUsageFrom(ctx)
	switch {
	case err == nil && resp != nil:
		usage.DNSQuery(et.DNSAnswered, time.Since(start))
	case err == ErrNameDoesNotExist || err == ErrNoRecordOfThisType:
		usage.DNSQuery(et.DNSNoRecord, time.Since(start))
	case errors.Is(err, amassdns.ErrNoAnswer):
		usage.DNSQuery(et.DNSNoAnswer, time.Since(start))
	default:
		usage.DNSQuery(et.DNSFailed, time.Since(start))
	}
	return resp, err
}

func wildcardDetected(ctx context.Context, resp *dns.Msg, r *amassdns.Resolvers) bool {
	name := strings.ToLower(utils.RemoveLastDot(resp.Question[0].Name))

	if dom, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil && dom != "" {
		return r.WildcardDetected(ctx, resp, dom)
	}
	return false
}

// dnsQuery asks the resolvers one question. With ErrNameDoesNotExist it
// returns the response as well: its answer holds the alias when the name
// asked about is an alias of a name that does not exist.
func dnsQuery(ctx context.Context, msg *dns.Msg, r *amassdns.Resolvers) (*dns.Msg, error) {
	if resp, err := r.Exchange(ctx, msg); err != nil {
		return nil, err
	} else if resp.Rcode == dns.RcodeNameError {
		return resp, ErrNameDoesNotExist
	} else if resp.Rcode == dns.RcodeSuccess {
		if len(resp.Answer) == 0 {
			return nil, ErrNoRecordOfThisType
		}
		return resp, nil
	}
	return nil, errors.New("unexpected response")
}
