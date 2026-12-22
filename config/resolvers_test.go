// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"reflect"
	"testing"
)

func TestSetTrustedResolversDoesNotOverwriteUntrustedResolvers(t *testing.T) {
	cfg := NewConfig()
	cfg.SetResolvers("10.0.0.1", " 10.0.0.2 ")
	cfg.SetTrustedResolvers("192.168.1.1", " 192.168.1.2 ", "192.168.1.1")

	wantUntrusted := []string{"10.0.0.1", "10.0.0.2"}
	if !reflect.DeepEqual(cfg.Resolvers, wantUntrusted) {
		t.Fatalf("Resolvers = %v, want %v", cfg.Resolvers, wantUntrusted)
	}

	wantTrusted := []string{"192.168.1.1", "192.168.1.2"}
	if !reflect.DeepEqual(cfg.TrustedResolvers, wantTrusted) {
		t.Fatalf("TrustedResolvers = %v, want %v", cfg.TrustedResolvers, wantTrusted)
	}

	cfg.SetTrustedResolvers("192.168.1.9")
	wantTrustedReplaced := []string{"192.168.1.9"}
	if !reflect.DeepEqual(cfg.TrustedResolvers, wantTrustedReplaced) {
		t.Fatalf("TrustedResolvers after replace = %v, want %v", cfg.TrustedResolvers, wantTrustedReplaced)
	}
	if !reflect.DeepEqual(cfg.Resolvers, wantUntrusted) {
		t.Fatalf("Resolvers changed after SetTrustedResolvers = %v, want %v", cfg.Resolvers, wantUntrusted)
	}
}
