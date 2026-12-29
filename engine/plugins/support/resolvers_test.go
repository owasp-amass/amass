// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	"github.com/owasp-amass/resolve/utils"
)

func TestPerformQueryAnswersFromTheSessionResolvers(t *testing.T) {
	sess := plugintest.NewSession(t)
	fake := sess.DNS(t)
	fake.Add(t,
		"www.example.com. 300 IN A 192.0.2.10",
		"www.example.com. 300 IN TXT \"hello\"",
		"10.2.0.192.in-addr.arpa. 300 IN PTR www.example.com.",
	)

	rr, err := PerformQuery(sess.Ctx(), "www.example.com", dns.TypeA)
	if err != nil || len(rr) != 1 || rr[0].(*dns.A).A.String() != "192.0.2.10" {
		t.Fatalf("A answer = %v, %v", rr, err)
	}
	if fake.Asked(dns.TypeA, "www.example.com") == 0 {
		t.Errorf("the query did not reach the session's resolver: %v", fake.Queries())
	}

	if _, err := PerformQuery(sess.Ctx(), "nope.example.com", dns.TypeA); err != ErrNameDoesNotExist {
		t.Errorf("a missing name gave %v", err)
	}
	if _, err := PerformQuery(sess.Ctx(), "www.example.com", dns.TypeAAAA); err != ErrNoRecordOfThisType {
		t.Errorf("a missing record type gave %v", err)
	}

	// A PTR query takes the address and asks for its reverse name.
	rr, err = PerformQuery(sess.Ctx(), "192.0.2.10", dns.TypePTR)
	if err != nil || len(rr) != 1 || rr[0].(*dns.PTR).Ptr != "www.example.com." {
		t.Errorf("PTR answer = %v, %v", rr, err)
	}
}

func TestPerformQuerySuppressesWildcardAnswers(t *testing.T) {
	sess := plugintest.NewSession(t)
	fake := sess.DNS(t)
	fake.Add(t,
		"*.example.com. 300 IN A 192.0.2.99",
		"www.example.com. 300 IN A 192.0.2.10",
	)

	// A name answered only by the wildcard is not reported...
	if rr, err := PerformQuery(sess.Ctx(), "guessed.example.com", dns.TypeA); err == nil {
		t.Errorf("a wildcard answer was returned: %v", rr)
	}
	// ...but one with its own records is.
	if rr, err := PerformQuery(sess.Ctx(), "www.example.com", dns.TypeA); err != nil || len(rr) != 1 {
		t.Errorf("a name with its own record gave %v, %v", rr, err)
	}
	// A name a DNS record named is real, so its answer is kept even in a wildcard zone.
	if rr, err := PerformQueryNoWildcard(sess.Ctx(), "target.example.com", dns.TypeA); err != nil || len(rr) != 1 {
		t.Errorf("PerformQueryNoWildcard gave %v, %v", rr, err)
	}
}

// A name exists when it has an address of either family or is an alias, not
// when nothing is recorded for it, when it has only other records, or when
// only its zone's wildcard answers for it. A name that does not exist is one
// query.
func TestNameExists(t *testing.T) {
	sess := plugintest.NewSession(t)
	fake := sess.DNS(t)
	fake.Add(t,
		"www.example.com. 300 IN A 192.0.2.10",
		"v6.example.com. 300 IN AAAA 2001:db8::10",
		"alias.example.com. 300 IN CNAME www.example.com.",
		"text.example.com. 300 IN TXT \"hello\"",
		"*.example.net. 300 IN A 192.0.2.99",
	)

	for name, want := range map[string]bool{"www.example.com": true, "v6.example.com": true,
		"alias.example.com": true, "text.example.com": false, "nope.example.com": false,
		"guessed.example.net": false} {
		if got := NameExists(sess.Ctx(), name); got != want {
			t.Errorf("NameExists(%s) = %v, want %v", name, got, want)
		}
	}
	if n := fake.Asked(dns.TypeA, "nope.example.com") + fake.Asked(dns.TypeAAAA, "nope.example.com"); n != 1 {
		t.Errorf("a name that does not exist was asked about %d times, want 1", n)
	}
}

// A question that fails is asked queryAttempts times and no more, and what
// went wrong is counted by its kind: an error the resolver answered with is
// not a question it gave no answer to.
func TestPerformQueryCountsWhatWentWrong(t *testing.T) {
	sess := plugintest.NewSession(t)
	fake := sess.DNS(t)
	fake.Fail("broken.example")
	fake.Silent("quiet.example")

	usage := &et.NetUsage{}
	ctx := et.WithNetUsage(sess.Ctx(), usage)

	if _, err := PerformQuery(ctx, "www.broken.example", dns.TypeA); err != ErrFailedMaxDNSAttempts {
		t.Fatalf("a name whose zone fails gave %v", err)
	}
	if n := fake.Asked(dns.TypeA, "www.broken.example"); n != queryAttempts {
		t.Errorf("the failing name was asked %d times, want %d", n, queryAttempts)
	}
	if d := usage.DNS(); d.Failed != queryAttempts || d.NoAnswer != 0 || d.Queries != queryAttempts {
		t.Errorf("after the failing name the counts are %+v", d)
	}

	// one question that gets no answer: it waits the whole timeout, which
	// the resolvers give up on within a quarter more
	start := time.Now()
	resp, err := countedQuery(ctx, utils.QueryMsg("www.quiet.example", dns.TypeA), amassdns.ResolversFrom(ctx))
	if !errors.Is(err, amassdns.ErrNoAnswer) || resp != nil {
		t.Fatalf("a question with no answer gave %v, %v", resp, err)
	}
	if took := time.Since(start); took < time.Second || took > 3*time.Second {
		t.Errorf("the question was given up on after %v, want a little over a second", took)
	}
	if d := usage.DNS(); d.NoAnswer != 1 || d.Failed != queryAttempts || d.Queries != queryAttempts+1 {
		t.Errorf("after the unanswered question the counts are %+v", d)
	}
}
