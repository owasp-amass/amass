// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"sync"
	"sync/atomic"

	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
)

type Scope struct {
	Session et.Session

	orgLock sync.Mutex
	orgs    map[string]oam.Asset
	// orgClaims caches the names stored organizations claim (orgs.go), by
	// organization ID
	orgClaims sync.Map

	domLock sync.Mutex
	domains map[string]oam.Asset

	addrLock  sync.Mutex
	addresses map[string]oam.Asset

	netLock  sync.Mutex
	networks map[string]oam.Asset

	asLock     sync.Mutex
	autsystems map[int]oam.Asset

	streetLock      sync.Mutex
	streetAddresses map[string]oam.Asset

	blLock    sync.Mutex
	blacklist map[string]bool

	// adm decides admission into scope (admission.go)
	adm admissions
	// st caches standings and holds what the gate kept back (scope_standing.go)
	st standings
	// ex holds the candidates the expansion is examining (examined.go)
	ex examined
	// rep shares the scope with the job's other workers (replica.go)
	rep atomic.Pointer[replica]
}

func New(sess et.Session) et.Scope {
	return &Scope{
		Session:         sess,
		orgs:            make(map[string]oam.Asset),
		domains:         make(map[string]oam.Asset),
		addresses:       make(map[string]oam.Asset),
		networks:        make(map[string]oam.Asset),
		autsystems:      make(map[int]oam.Asset),
		streetAddresses: make(map[string]oam.Asset),
		blacklist:       make(map[string]bool),
	}
}

func CreateFromConfigScope(sess et.Session) et.Scope {
	scope := New(sess)
	config := sess.Config()

	// first, as the names on it are not taken into the scope
	for _, bl := range config.Scope.Blacklist {
		scope.AddBlacklist(bl)
	}
	for _, d := range config.Domains() {
		scope.AddDomain(d)
	}
	for _, addr := range config.Scope.Addresses {
		scope.AddAddress(addr.String())
	}
	for _, cidr := range config.Scope.CIDRs {
		scope.AddCIDR(cidr.String())
	}
	for _, asn := range config.Scope.ASNs {
		scope.AddASN(asn)
	}
	for _, name := range config.Scope.Organizations {
		scope.AddOrgByName(name)
	}
	return scope
}
