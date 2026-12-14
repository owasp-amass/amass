// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package banner_probes

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
)

//go:embed protocols.json
var protocolsJSON []byte

const (
	// defaultDialTimeout is used when the caller passes a non-positive dial
	// timeout (for example in tests); production threads the configured value.
	defaultDialTimeout = 2 * time.Second
	readTimeout        = 5 * time.Second
	// maxGreeting bounds what is read and stored from a greeting.
	maxGreeting = 512
)

type protocol struct {
	ServiceType string `json:"service_type"`
	Ports       []int  `json:"ports"`
	TLSPorts    []int  `json:"tls_ports,omitempty"`
	Greeting    string `json:"greeting"`
	Source      string `json:"source"`
	TLSSource   string `json:"tls_source,omitempty"`
	// AnyPort marks a greeting distinctive enough to be recognized on any
	// port, not only on the ports listed for it.
	AnyPort bool `json:"any_port,omitempty"`
	re      *regexp.Regexp
}

type catalog struct {
	License   string     `json:"_license"`
	About     string     `json:"_about"`
	Protocols []protocol `json:"protocols"`
}

func (c catalog) validate() error {
	seen := map[int]string{}
	for i, p := range c.Protocols {
		if p.ServiceType == "" || (len(p.Ports)+len(p.TLSPorts) == 0 && !p.AnyPort) ||
			!strings.HasPrefix(p.Source, "https://") {
			return fmt.Errorf("protocol %d: service_type, ports (or any_port) and a source are required", i)
		}
		if len(p.TLSPorts) > 0 && !strings.HasPrefix(p.TLSSource, "https://") {
			return fmt.Errorf("protocol %s: tls_ports need a tls_source", p.ServiceType)
		}
		for _, port := range append(slices.Clone(p.Ports), p.TLSPorts...) {
			if port < 1 || port > 65535 {
				return fmt.Errorf("protocol %s: port %d is out of range", p.ServiceType, port)
			}
			if other, ok := seen[port]; ok {
				return fmt.Errorf("port %d is listed for %s and %s", port, other, p.ServiceType)
			}
			seen[port] = p.ServiceType
		}

		re, err := regexp.Compile(p.Greeting)
		if err != nil {
			return fmt.Errorf("protocol %s: %w", p.ServiceType, err)
		}
		c.Protocols[i].re = re
	}

	return nil
}

var loadCatalog = sync.OnceValues(func() (catalog, error) {
	var c catalog
	dec := json.NewDecoder(strings.NewReader(string(protocolsJSON)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("protocols.json: %w", err)
	}
	if err := c.validate(); err != nil {
		return c, fmt.Errorf("protocols.json: %w", err)
	}

	return c, nil
})

// The catalog's ports, and the ports a hello lists, are claimed from the
// HTTP probes.
func init() {
	if c, err := loadCatalog(); err == nil {
		support.ClaimPorts("banner", c.probedPorts()...)
	}
	if h, err := loadHellos(); err == nil {
		support.ClaimPorts("banner", h.ports()...)
	}
}

// probedPorts lists every port the catalog probes, in order.
func (c catalog) probedPorts() []int {
	var out []int
	for _, p := range c.Protocols {
		out = append(out, p.Ports...)
		out = append(out, p.TLSPorts...)
	}
	slices.Sort(out)
	return out
}

// tlsPort reports whether the server on port expects a TLS handshake first.
func (c catalog) tlsPort(port int) bool {
	for _, p := range c.Protocols {
		if slices.Contains(p.TLSPorts, port) {
			return true
		}
	}

	return false
}

// classify returns the protocol listed for port whose greeting the line
// matches, or else a protocol recognized on any port whose greeting it
// matches.
func (c catalog) classify(port int, line string) (protocol, bool) {
	for _, p := range c.Protocols {
		if (slices.Contains(p.Ports, port) || slices.Contains(p.TLSPorts, port)) && p.re.MatchString(line) {
			return p, true
		}
	}
	for _, p := range c.Protocols {
		if p.AnyPort && p.re.MatchString(line) {
			return p, true
		}
	}

	return protocol{}, false
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)
