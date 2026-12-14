// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package banner_probes

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed hellos.json
var hellosJSON []byte

// hello is a short message a client of a protocol sends first, for a
// server that waits for its client to speak: sent to a silent port, its
// answer names the protocol.
type hello struct {
	Name string `json:"name"`
	// ServiceType is what an answer Response matches is recorded as; empty
	// for a hello whose answers are only read against the greetings
	// catalog, as a generic hello's are.
	ServiceType string `json:"service_type,omitempty"`
	// Ports are the ports the hello is sent to first; a port the hello
	// lists is probed by the banner probe when scope.ports lists it.
	Ports []int `json:"ports,omitempty"`
	// Rarity, from 1 to 9, says how seldom the hello draws an answer on a
	// port it does not list: it is sent there only when it is at most
	// options.probe_intensity.
	Rarity   int    `json:"rarity"`
	Payload  string `json:"payload"`
	Response string `json:"response,omitempty"`
	Source   string `json:"source"`
	payload  []byte
	re       *regexp.Regexp
}

type helloCatalog struct {
	License string  `json:"_license"`
	About   string  `json:"_about"`
	Hellos  []hello `json:"hellos"`
}

func (c helloCatalog) validate() error {
	names := map[string]bool{}
	for i, h := range c.Hellos {
		if h.Name == "" || names[h.Name] || !strings.HasPrefix(h.Source, "https://") {
			return fmt.Errorf("hello %d: a unique name and a source are required", i)
		}
		names[h.Name] = true
		if h.Rarity < 1 || h.Rarity > 9 {
			return fmt.Errorf("hello %s: rarity %d is not from 1 to 9", h.Name, h.Rarity)
		}
		if (h.ServiceType == "") != (h.Response == "") {
			return fmt.Errorf("hello %s: service_type and response go together", h.Name)
		}
		for _, p := range h.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("hello %s: port %d is out of range", h.Name, p)
			}
		}
		payload, err := hex.DecodeString(h.Payload)
		if err != nil || len(payload) == 0 {
			return fmt.Errorf("hello %s: the payload is not hexadecimal bytes", h.Name)
		}
		c.Hellos[i].payload = payload
		if h.Response != "" {
			re, err := regexp.Compile(h.Response)
			if err != nil {
				return fmt.Errorf("hello %s: %w", h.Name, err)
			}
			c.Hellos[i].re = re
		}
	}
	return nil
}

var loadHellos = sync.OnceValues(func() (helloCatalog, error) {
	var c helloCatalog
	dec := json.NewDecoder(strings.NewReader(string(hellosJSON)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("hellos.json: %w", err)
	}
	if err := c.validate(); err != nil {
		return c, fmt.Errorf("hellos.json: %w", err)
	}
	return c, nil
})

// forPort lists the hellos to send to a silent port at intensity: those
// that list the port first, then the others whose rarity is at most
// intensity, each in the catalog's order. Intensity 0 sends none.
func (c helloCatalog) forPort(port, intensity int) []hello {
	if intensity <= 0 {
		return nil
	}
	var first, rest []hello
	for _, h := range c.Hellos {
		switch {
		case slices.Contains(h.Ports, port):
			first = append(first, h)
		case h.Rarity <= intensity:
			rest = append(rest, h)
		}
	}
	return append(first, rest...)
}

// ports lists every port a hello lists, in order.
func (c helloCatalog) ports() []int {
	var out []int
	for _, h := range c.Hellos {
		out = append(out, h.Ports...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
