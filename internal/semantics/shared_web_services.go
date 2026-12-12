// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed shared_web_services.json
var sharedWebServicesJSON []byte

// SharedWebServiceEntry is a web service that hosts pages for many
// organizations.
type SharedWebServiceEntry struct {
	Host string `json:"host"`
	What string `json:"what"`
}

type sharedWebServices struct {
	License  string                  `json:"_license"`
	About    string                  `json:"_about"`
	Services []SharedWebServiceEntry `json:"services"`
}

var loadSharedWebServices = sync.OnceValue(func() sharedWebServices {
	var s sharedWebServices
	dec := json.NewDecoder(bytes.NewReader(sharedWebServicesJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		panic("shared_web_services.json: " + err.Error())
	}
	for i, e := range s.Services {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Host), "."))
		if host == "" || strings.TrimSpace(e.What) == "" {
			panic("shared_web_services.json: every service needs a host and what it is")
		}
		s.Services[i].Host = host
	}
	return s
})

// SharedWebService reports whether host is a web service that hosts pages
// for many organizations, or a name below one, and what the service is.
func SharedWebService(host string) (SharedWebServiceEntry, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return SharedWebServiceEntry{}, false
	}
	for _, e := range loadSharedWebServices().Services {
		if host == e.Host || strings.HasSuffix(host, "."+e.Host) {
			return e, true
		}
	}
	return SharedWebServiceEntry{}, false
}
