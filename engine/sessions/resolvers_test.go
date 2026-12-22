// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"reflect"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

func TestDNSResolversContextAndConfigSelection(t *testing.T) {
	if got := DNSResolversFromContext(context.Background()); got != nil {
		t.Fatalf("expected nil resolvers from plain context, got %v", got)
	}

	ctx := WithDNSResolvers(context.Background(), []string{" 10.0.0.1 ", "", "10.0.0.1", "10.0.0.2"})
	got := DNSResolversFromContext(ctx)
	want := []string{"10.0.0.1", "10.0.0.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DNSResolversFromContext() = %v, want %v", got, want)
	}

	// Mutating returned slice must not affect context value.
	got[0] = "mutated"
	if again := DNSResolversFromContext(ctx); !reflect.DeepEqual(again, want) {
		t.Fatalf("context resolvers mutated: got %v, want %v", again, want)
	}

	cfg := config.NewConfig()
	cfg.SetResolvers("10.0.0.1")
	if sel := configuredDNSResolvers(cfg); !reflect.DeepEqual(sel, []string{"10.0.0.1"}) {
		t.Fatalf("configuredDNSResolvers(untrusted only) = %v, want [10.0.0.1]", sel)
	}

	cfg.SetTrustedResolvers("192.168.1.5")
	if sel := configuredDNSResolvers(cfg); !reflect.DeepEqual(sel, []string{"192.168.1.5"}) {
		t.Fatalf("configuredDNSResolvers(with trusted) = %v, want [192.168.1.5]", sel)
	}
}
