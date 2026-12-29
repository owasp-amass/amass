// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scans

import (
	"bytes"
	"testing"
)

// A scan's results are a file someone hands over: whatever it holds, it
// is read as one of the scanners' formats or refused, and a file that is
// read is never said to be no scanner's. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzRead(f *testing.F) {
	f.Add([]byte(`{"template-id":"tech-detect","host":"https://www.owasp.org","matched-at":"https://www.owasp.org/login",` +
		`"ip":"198.51.100.7","port":"443"}` + "\n" + `{"template-id":"ssh","host":"198.51.100.8:22","ip":"198.51.100.8"}` + "\n"))
	f.Add([]byte(`[{"template-id":"tech-detect","host":"https://www.owasp.org","ip":"198.51.100.7","port":"443"}]`))
	f.Add([]byte(`<?xml version="1.0" ?><NessusClientData_v2><Report name="weekly"><ReportHost name="www.owasp.org">` +
		`<HostProperties><tag name="host-ip">198.51.100.7</tag><tag name="host-fqdn">www.owasp.org</tag></HostProperties>` +
		`<ReportItem port="443" svc_name="www" protocol="tcp"/><ReportItem port="0" protocol="tcp"/></ReportHost>` +
		`<ReportHost name="2001:db8::7"><ReportItem port="22" protocol="tcp"/></ReportHost></Report></NessusClientData_v2>`))
	f.Add([]byte(`<report id="r1"><report id="r1"><results><result id="a"><host>198.51.100.7<hostname>www.owasp.org` +
		`</hostname></host><port>443/tcp</port></result><result id="b"><host>198.51.100.9</host><port>general/tcp</port>` +
		`</result></results></report></report>`))
	f.Add([]byte("\xef\xbb\xbf  {\"host\":\"[2001:db8::7]:99999\",\"port\":\"-1\"}"))
	f.Add([]byte(`{"host":":","ip":"not an address","port":"tcp"}`))
	f.Add([]byte(`<NessusClientData_v2><Report><ReportHost name=""><ReportItem port="x" protocol=""/>`))
	f.Add([]byte(`<other/>`))
	f.Add([]byte("address,name\n198.51.100.7,www.owasp.org\n"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		file, scanner, err := Read(bytes.NewReader(data))
		if err != nil {
			return
		}
		if scanner != Nuclei && scanner != Greenbone && scanner != Nessus {
			t.Fatalf("a scan was read as %q's", scanner)
		}
		if len(file.Items) > file.Rows*3 {
			t.Fatalf("%d assets from %d rows", len(file.Items), file.Rows)
		}
		for _, item := range file.Items {
			if item.Key == "" {
				t.Fatalf("an asset with nothing to match it by: %+v", item)
			}
		}
	})
}
