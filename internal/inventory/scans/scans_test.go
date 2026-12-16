// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scans

import (
	"sort"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// items lists what a scan reached, a kind and a key a line, in order.
func items(t *testing.T, f inventory.File) string {
	t.Helper()
	var out []string
	for _, it := range f.Items {
		line := string(it.Kind) + " " + it.Key
		if len(it.Addresses) > 0 {
			line += " -> " + strings.Join(it.Addresses, ",")
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func TestReadNuclei(t *testing.T) {
	jsonl := `{"template-id":"tech-detect","host":"https://www.owasp.org","matched-at":"https://www.owasp.org/login","ip":"198.51.100.7","port":"443"}
{"template-id":"ssh-auth-methods","host":"198.51.100.8:22","matched-at":"198.51.100.8:22","ip":"198.51.100.8"}

{"template-id":"dns-caa","host":"owasp.org","matched-at":"owasp.org"}
`
	f, scanner, err := Read(strings.NewReader(jsonl))
	if err != nil || scanner != Nuclei {
		t.Fatalf("%v %s", err, scanner)
	}
	want := "address 198.51.100.7\naddress 198.51.100.8\nname owasp.org\nname www.owasp.org -> 198.51.100.7\n" +
		"service 198.51.100.7:tcp:443\nservice 198.51.100.8:tcp:22"
	if got := items(t, f); got != want {
		t.Errorf("items\n%s\nwant\n%s", got, want)
	}
	// the export as one array reads the same
	array := `[{"template-id":"tech-detect","host":"https://www.owasp.org","ip":"198.51.100.7","port":"443"}]`
	if f, _, err := Read(strings.NewReader(array)); err != nil || !strings.Contains(items(t, f), "service 198.51.100.7:tcp:443") {
		t.Errorf("%v %s", err, items(t, f))
	}
	if _, _, err := Read(strings.NewReader(`{"name":"x"}`)); err == nil {
		t.Error("JSON that is not Nuclei's was read as a scan")
	}
}

func TestReadNessus(t *testing.T) {
	nessus := `<?xml version="1.0" ?>
<NessusClientData_v2><Report name="weekly">
<ReportHost name="www.owasp.org"><HostProperties>
<tag name="host-ip">198.51.100.7</tag><tag name="host-fqdn">www.owasp.org</tag></HostProperties>
<ReportItem port="443" svc_name="www" protocol="tcp" severity="0" pluginID="22964"/>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506"/>
<ReportItem port="161" svc_name="snmp" protocol="udp" severity="2" pluginID="10264"/>
</ReportHost>
<ReportHost name="2001:db8::7"><HostProperties><tag name="host-ip">2001:db8::7</tag></HostProperties>
<ReportItem port="22" protocol="tcp" pluginID="10267"/></ReportHost>
</Report></NessusClientData_v2>`
	f, scanner, err := Read(strings.NewReader(nessus))
	if err != nil || scanner != Nessus {
		t.Fatalf("%v %s", err, scanner)
	}
	got := items(t, f)
	for _, want := range []string{"name www.owasp.org -> 198.51.100.7", "service 198.51.100.7:tcp:443",
		"service 198.51.100.7:udp:161", "address 2001:db8::7"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, ":0") {
		t.Errorf("a result on the host as a whole was read as a port:\n%s", got)
	}
}

func TestReadGreenbone(t *testing.T) {
	for name, report := range map[string]string{
		"a report":         `<report id="r1"><report id="r1"><results>%s</results></report></report>`,
		"GMP's answer":     `<get_reports_response status="200"><report id="r1"><report id="r1"><results>%s</results></report></report></get_reports_response>`,
		"a report's inner": `<report id="r1"><results>%s</results></report>`,
	} {
		results := `<result id="a"><host>198.51.100.7<asset asset_id="x"/><hostname>www.owasp.org</hostname></host><port>443/tcp</port></result>
<result id="b"><host>198.51.100.9</host><port>general/tcp</port></result>`
		f, scanner, err := Read(strings.NewReader(strings.Replace(report, "%s", results, 1)))
		if err != nil || scanner != Greenbone {
			t.Fatalf("%s: %v %s", name, err, scanner)
		}
		got := items(t, f)
		want := "address 198.51.100.7\naddress 198.51.100.9\nname www.owasp.org -> 198.51.100.7\nservice 198.51.100.7:tcp:443"
		if got != want {
			t.Errorf("%s: items\n%s\nwant\n%s", name, got, want)
		}
	}
}

func TestReadRefuses(t *testing.T) {
	for name, data := range map[string]string{
		"nothing":      "  ",
		"CSV":          "host,ip\nwww.owasp.org,198.51.100.7\n",
		"other XML":    "<nmaprun></nmaprun>",
		"no host":      `<NessusClientData_v2><Report/></NessusClientData_v2>`,
		"broken lines": `{"template-id":"x","host":"owasp.org"}` + "\n{",
	} {
		if _, _, err := Read(strings.NewReader(data)); err == nil {
			t.Errorf("%s was read as a scan", name)
		}
	}
}
