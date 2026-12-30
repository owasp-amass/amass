// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v6/config"
	et "github.com/owasp-amass/amass/v6/engine/types"
	amassnet "github.com/owasp-amass/amass/v6/internal/net"
	amasshttp "github.com/owasp-amass/amass/v6/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

// PortSource describes how a data source is asked for the open ports it saw
// on an address. The ports are never stored: the active probes try them, and
// a service is recorded only when it answers a probe.
type PortSource struct {
	// Every is the time between two requests.
	Every time.Duration
	// Request builds the request for an address, or nil when the
	// credentials lack what the source needs.
	Request func(addr string, cred *config.Credentials) *amasshttp.Request
	// Parse reads the open ports from the answer.
	Parse func(body string) ([]int, error)
}

// maxReportedPorts bounds the ports of one address taken from a source. A
// host that seems to have every port open is a decoy or a firewall.
const maxReportedPorts = 100

type portSearch struct {
	name   string
	src    PortSource
	rlimit *rate.Limiter
	source *et.Source
}

func newPortSearch(name string, src PortSource) *portSearch {
	return &portSearch{
		name:   name,
		src:    src,
		rlimit: rate.NewLimiter(rate.Every(src.Every), 1),
		source: &et.Source{Name: name, Confidence: 80},
	}
}

// register adds the handler of the source's ports to those of plugin p. Its
// position is before the probes'.
func (s *portSearch) register(r et.Registry, p et.Plugin) error {
	return r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         s.name + "-Ports-Handler",
		Position:     38,
		MaxInstances: MidHandlerInstances,
		Transforms:   []string{string(oam.Service)},
		EventType:    oam.IPAddress,
		Callback:     s.check,
	})
}

// check asks for the ports of an address the probes are about to reach: one
// in scope by itself, in an active run whose ports nothing narrows.
func (s *portSearch) check(e *et.Event) error {
	ip, ok := e.Entity.Asset.(*oamnet.IPAddress)
	if !ok {
		return errors.New("failed to extract the IPAddress asset")
	}
	cfg := e.Session.Config()
	if !cfg.Active || !cfg.ProbesDefaultPorts() {
		return nil
	}
	addr := ip.Address.String()
	if reserved, _ := amassnet.IsReservedAddress(addr); reserved {
		return nil
	}
	if st := e.Session.Scope().Standing(ip); st != et.InScope && st != et.StandingAdmitted {
		return nil
	}

	var usable []*config.Credentials
	for _, cred := range configuredCredentials(cfg, s.name) {
		if s.src.Request(addr, cred) != nil {
			usable = append(usable, cred)
		}
	}
	// most addresses a sweep reached have no host, and one a second is
	// asked about; the event comes again when such an address gets a name
	if len(usable) == 0 || sweptUnnamed(e) {
		return nil
	}

	since, err := TTLStartTime(cfg, string(oam.IPAddress), string(oam.Service), s.name)
	if err != nil {
		return err
	}
	if AssetMonitoredWithinTTL(e.Session, e.Entity, s.source, since) {
		return nil
	}
	for _, cred := range usable {
		ports, err := s.ask(e, s.src.Request(addr, cred))
		if err != nil {
			e.Session.Log().Info("the data source gave no ports", "address", addr, "error", err.Error(),
				slog.Group("plugin", "name", s.name, "handler", s.name+"-Ports-Handler"))
			continue
		}
		noteReportedPorts(e, ports)
		MarkAssetMonitored(e.Session, e.Entity, s.source)
		break
	}
	return nil
}

func (s *portSearch) ask(e *et.Event, req *amasshttp.Request) ([]int, error) {
	_ = WaitLimit(e.Session.Ctx(), s.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, req)
	switch {
	case err != nil:
		return nil, err
	case resp.StatusCode == http.StatusNotFound:
		// the source has not seen the address
		return nil, nil
	case resp.StatusCode != http.StatusOK:
		return nil, errors.New("status " + strings.TrimSpace(resp.Status))
	}
	return s.src.Parse(resp.Body)
}

// reported holds the ports the data sources saw on each address, by session
// and the address's entity ID.
var reported = struct {
	sync.Mutex
	ports map[uuid.UUID]map[string][]int
}{ports: map[uuid.UUID]map[string][]int{}}

// noteReportedPorts keeps the ports for the probes of the event's address,
// until the session ends.
func noteReportedPorts(e *et.Event, ports []int) {
	ports = slices.DeleteFunc(slices.Clone(ports), func(p int) bool { return p < 1 || p > 65535 })
	if len(ports) == 0 {
		return
	}
	id := e.Session.ID()

	reported.Lock()
	defer reported.Unlock()
	if reported.ports[id] == nil {
		reported.ports[id] = map[string][]int{}
		context.AfterFunc(e.Session.Ctx(), func() {
			reported.Lock()
			defer reported.Unlock()
			delete(reported.ports, id)
		})
	}
	all := slices.Compact(slices.Sorted(slices.Values(append(reported.ports[id][e.Entity.ID], ports...))))
	reported.ports[id][e.Entity.ID] = all[:min(len(all), maxReportedPorts)]
}

// ReportedPorts returns the ports that data sources saw open on the event's
// address, for its probes to try beside the configuration's.
func ReportedPorts(e *et.Event) []int {
	reported.Lock()
	defer reported.Unlock()
	return slices.Clone(reported.ports[e.Session.ID()][e.Entity.ID])
}
