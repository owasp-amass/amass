// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"maps"
	"net/http"
	"slices"

	"golang.org/x/net/http/httpguts"
)

const (
	// ProbeHeadersOption names the HTTP headers that active requests to the
	// target carry, such as the one a bug bounty program asks its testers for.
	ProbeHeadersOption = "probe_headers"
	// ProbeRateOption is the most active requests and connections a second
	// that the enumeration sends to its targets, all hosts together.
	ProbeRateOption = "probe_rate"
)

// ownHeaders are the headers a request's own content or connection sets.
var ownHeaders = []string{"Connection", "Content-Length", "Host", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// CheckProbeHeader reports what is wrong with a header for active requests.
func CheckProbeHeader(name, value string) error {
	switch {
	case !httpguts.ValidHeaderFieldName(name):
		return fmt.Errorf("%q is not the name of an HTTP header", name)
	case slices.Contains(ownHeaders, http.CanonicalHeaderKey(name)):
		return fmt.Errorf("the header %s cannot be set: each request has its own", name)
	case value == "" || !httpguts.ValidHeaderFieldValue(value):
		return fmt.Errorf("the header %s has no value, or one HTTP does not allow", name)
	}
	return nil
}

// ProbeHeaders returns options.probe_headers. A header that cannot be sent
// is an error: a run that left it out would break the rules it is there for.
func (c *Config) ProbeHeaders() (map[string]string, error) {
	if c == nil || c.Options[ProbeHeadersOption] == nil {
		return nil, nil
	}

	set := map[string]string{}
	switch v := c.Options[ProbeHeadersOption].(type) {
	case map[string]string:
		maps.Copy(set, v)
	case map[string]any:
		for name, value := range v {
			text, ok := value.(string)
			if !ok {
				return nil, fmt.Errorf("options.%s: the value of %s is not text", ProbeHeadersOption, name)
			}
			set[name] = text
		}
	default:
		return nil, fmt.Errorf("options.%s must hold headers, each a name and its value", ProbeHeadersOption)
	}
	for name, value := range set {
		if err := CheckProbeHeader(name, value); err != nil {
			return nil, fmt.Errorf("options.%s: %w", ProbeHeadersOption, err)
		}
	}
	return set, nil
}

// ProbeRate returns options.probe_rate, or 0 when there is no limit. A value
// that is no number above 0 is an error, for the same reason as a header.
func (c *Config) ProbeRate() (float64, error) {
	if c == nil || c.Options[ProbeRateOption] == nil {
		return 0, nil
	}

	var n float64
	switch v := c.Options[ProbeRateOption].(type) {
	case int:
		n = float64(v)
	case float64:
		n = v
	}
	if n <= 0 {
		return 0, fmt.Errorf("options.%s must be a number of requests a second, above 0", ProbeRateOption)
	}
	return n, nil
}

// SetOption sets an option of the configuration.
func (c *Config) SetOption(name string, value any) {
	if c.Options == nil {
		c.Options = map[string]any{}
	}
	c.Options[name] = value
}
