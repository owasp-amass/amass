// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graphtest

import (
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// DNSRecord builds an Evidence entry for a stored DNS record of a type.
func DNSRecord(rrType int, data string) graph.Evidence {
	return graph.Evidence{Kind: "DNSRecordProperty", Property: map[string]any{"property_name": "dns_record",
		"header": map[string]any{"rr_type": rrType, "class": 1}, "data": data}}
}

// TXTRecord builds an Evidence entry for a stored TXT record.
func TXTRecord(data string) graph.Evidence { return DNSRecord(graph.RRTypeTXT, data) }

// CAARecord builds an Evidence entry for a stored CAA record, its data
// rendered as `<flags> <tag> "<value>"`.
func CAARecord(data string) graph.Evidence { return DNSRecord(graph.RRTypeCAA, data) }

// SimpleProp builds an Evidence entry for a stored general.SimpleProperty.
func SimpleProp(name, value string) graph.Evidence {
	return graph.Evidence{Kind: "SimpleProperty",
		Property: map[string]any{"property_name": name, "property_value": value}}
}
