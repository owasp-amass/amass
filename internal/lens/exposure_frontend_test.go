// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A name answering with a plain web page on the ports of three different
// services is a front end answering every port: those answers leave the
// database and management classes. Two such ports, or a service whose
// software is identified, are taken as they are.
func TestFrontEndServices(t *testing.T) {
	rules := loadExposureRules()
	if rules.FrontEnd.MinPorts != 3 || rules.FrontEnd.Title == "" || rules.FrontEnd.Rationale == "" {
		t.Fatalf("front_end rule: %+v", rules.FrontEnd)
	}
	svc := func(id, endpoint, port string, identified bool) ExposedService {
		s := ExposedService{Service: graph.Asset{ID: id, Type: "Service"}, ServiceType: "web-service",
			Endpoints: []string{endpoint}, Ports: []string{port}}
		if identified {
			s.Identified = []IdentifiedProduct{{Product: "Example Search"}}
		}
		return s
	}

	unusual := func(s ExposedService) ExposedService {
		s.UnusualPorts = s.Ports
		return s
	}
	got := frontEndServices(rules, []ExposedService{
		svc("a1", "www.acme.example:5984", "5984/TCP", false),
		svc("a2", "www.acme.example:9200", "9200/TCP", false),
		svc("a3", "www.acme.example:2375", "2375/TCP", false),
		svc("b1", "db.acme.example:5984", "5984/TCP", false),
		svc("b2", "db.acme.example:9200", "9200/TCP", true),
		svc("b3", "db.acme.example:2379", "2379/TCP", false),
		svc("c1", "api.acme.example:443", "443/TCP", false),
		unusual(svc("a4", "www.acme.example:8444", "8444/TCP", false)),
		svc("a5", "www.acme.example:443", "443/TCP", false),
		unusual(svc("c2", "api.acme.example:8444", "8444/TCP", false)),
	})
	// a front end's answer on an unusual port is its too, not an unusual
	// service; its usual web port keeps its own checks
	for id, want := range map[string]bool{"a1": true, "a2": true, "a3": true, "b1": false, "b2": false, "b3": false,
		"c1": false, "a4": true, "a5": false, "c2": false} {
		if got[id] != want {
			t.Errorf("%s answered by a front end = %v, want %v", id, got[id], want)
		}
	}

	// the container and cluster APIs are a class of their own, rated apart
	// from device management
	svcPort := svc("k", "k8s.acme.example:6443", "6443/TCP", false)
	if i := classOfService(rules, svcPort); i < 0 || rules.Classes[i].Name != "cluster_management" {
		t.Errorf("6443 falls in class %d", i)
	}
}
