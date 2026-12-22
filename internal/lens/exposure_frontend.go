// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"net"
	"slices"
	"strings"
)

// frontEndRule tells a front end (a CDN, WAF or load balancer) answering on
// every port it is asked on from the services behind it: one name answering
// with a generic service type, and nothing identified, on the ports of at
// least MinPorts different classed services.
type frontEndRule struct {
	MinPorts     int      `json:"min_ports"`
	ServiceTypes []string `json:"service_types"`
	Title        string   `json:"title"`
	Rationale    string   `json:"rationale"`
}

// frontEndServices are the services, by ID, a front end answered for: on
// each name whose services of a generic type with nothing identified fall
// in classes on at least the rule's MinPorts ports, every such service of
// the name on a classed or an unusual port. A server rarely runs that many
// different services at once; a CDN or WAF answers on every port it is
// asked on, so none of its answers says what runs behind it.
func frontEndServices(rules exposureRules, services []ExposedService) map[string]bool {
	fe := rules.FrontEnd
	if fe.MinPorts < 1 {
		return nil
	}
	byHost := map[string][]ExposedService{}
	for _, svc := range services {
		// a classed port, or an unusual one; the usual web ports keep
		// their own checks (titles, login pages)
		if len(svc.Identified) > 0 || (classOfService(rules, svc) < 0 && len(svc.UnusualPorts) == 0) ||
			!slices.ContainsFunc(fe.ServiceTypes, func(t string) bool { return strings.EqualFold(t, svc.ServiceType) }) {
			continue
		}
		for _, e := range svc.Endpoints {
			host := e
			if h, _, err := net.SplitHostPort(e); err == nil {
				host = h
			}
			byHost[strings.ToLower(host)] = append(byHost[strings.ToLower(host)], svc)
		}
	}

	out := map[string]bool{}
	for _, list := range byHost {
		// the ports of classed services decide; the others follow
		ports := map[string]bool{}
		for _, svc := range list {
			if classOfService(rules, svc) < 0 {
				continue
			}
			for _, p := range svc.Ports {
				ports[p] = true
			}
		}
		if len(ports) < fe.MinPorts {
			continue
		}
		for _, svc := range list {
			out[svc.Service.ID] = true
		}
	}
	return out
}
