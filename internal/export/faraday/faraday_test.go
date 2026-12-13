// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package faraday

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

func report(t *testing.T) Report {
	t.Helper()
	findings := []export.Finding{
		{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "medium",
			Asset: "3389/tcp", AssetType: "Service", Via: "198.51.100.7", AttackStep: "Use a remote service",
			Tactic: "Initial Access", Techniques: []string{"T1133", "T1021.001"}, Fix: "Put it behind a gateway",
			Detail: "Answers on 3389/tcp"},
		{Lens: "vulns", Kind: "known_vulnerability", Title: "Software with a known vulnerability", Severity: "high",
			Asset: "nginx 1.18.0", AssetType: "Product", Via: "www.acme.example:443", Vulnerability: "cve-2021-23017",
			Detail: "A resolver flaw, \"off by one\"", Fix: "Update the software"},
		{Lens: "exposure", Kind: "web_admin", Title: "A management page", Severity: "low", Asset: "www.acme.example:443",
			AssetType: "Service"},
		{Lens: "mail", Kind: "no_dmarc", Title: "No DMARC policy", Severity: "info", Asset: "acme.example",
			AssetType: "FQDN", Detail: "Two lines:\nthe second"},
		{Lens: "exposure", Kind: "open_dns", Title: "An open resolver", Severity: "low", Asset: "53/udp",
			AssetType: "Service", Via: "2001:db8::10"},
		{Lens: "exposure", Kind: "login", Title: "A login page open to the Internet", Severity: "low",
			Asset: "https://WWW.acme.example/login?next=/a&b=c", AssetType: "URL"},
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "low",
			Asset: "Pat Example", AssetType: "Person"},
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "low", Count: 14},
	}
	return Build(findings, export.Identify("Organization", "Acme Example", findings))
}

// A finding is a vulnerability of the host it is about, or of the
// service on that host; one about no host is left out and counted. None
// is confirmed, no score is given, and no person is named.
func TestBuild(t *testing.T) {
	r := report(t)
	hosts, services, vulnerabilities := r.Counts()
	if hosts != 4 || services != 3 || vulnerabilities != 6 || r.NoHost != 2 {
		t.Fatalf("%d hosts, %d services, %d vulnerabilities, %d about no host", hosts, services, vulnerabilities, r.NoHost)
	}
	rdp, www, apex, six := r.Hosts[0], r.Hosts[1], r.Hosts[2], r.Hosts[3]
	if rdp.IP != "198.51.100.7" || len(rdp.Hostnames) != 0 || len(rdp.Vulnerabilities) != 0 || rdp.Services[0].Port != 3389 ||
		rdp.Services[0].Protocol != "tcp" || rdp.Services[0].Name != "unknown" || rdp.Services[0].Status != "open" {
		t.Errorf("a host that is an address: %+v", rdp)
	}
	remote := rdp.Services[0].Vulnerabilities[0]
	if remote.Name != "Remote access open to the Internet" || remote.Severity != "med" || remote.Confirmed ||
		remote.Status != "open" || remote.Type != "Vulnerability" || remote.Resolution != "Put it behind a gateway" ||
		remote.Desc != "Answers on 3389/tcp\n\nAttack step: Use a remote service\n\nMITRE ATT&CK: Initial Access: "+
			"T1133, T1021.001\n\n"+note || len(remote.Refs) != 2 || remote.Refs[1].Name !=
		"https://attack.mitre.org/techniques/T1021/001/" || remote.Refs[0].Type != "other" ||
		!strings.HasPrefix(remote.ExternalID, "amass-") || len(remote.ExternalID) != 22 || len(remote.CVE) != 0 ||
		remote.CVSS3.Base != nil || strings.Join(remote.Tags, "") != "amass" {
		t.Errorf("a finding about a service: %+v", remote)
	}
	// two findings on one service, and a web address on its host
	if www.IP != "www.acme.example" || strings.Join(www.Hostnames, "") != "www.acme.example" || len(www.Services) != 1 ||
		len(www.Services[0].Vulnerabilities) != 2 || len(www.Vulnerabilities) != 1 {
		t.Fatalf("a host that is a name: %+v", www)
	}
	flaw := www.Services[0].Vulnerabilities[0]
	if flaw.Name != "CVE-2021-23017: Software with a known vulnerability" || flaw.Severity != "high" ||
		strings.Join(flaw.CVE, "") != "CVE-2021-23017" || len(flaw.Refs) != 1 ||
		!strings.HasPrefix(flaw.Desc, "Affected: nginx 1.18.0\n\nA resolver flaw") {
		t.Errorf("a known vulnerability: %+v", flaw)
	}
	if page := www.Vulnerabilities[0]; !strings.HasPrefix(page.Desc, "Affected: https://WWW.acme.example/login") ||
		page.Severity != "low" {
		t.Errorf("a finding about a web address: %+v", page)
	}
	if apex.IP != "acme.example" || apex.Vulnerabilities[0].Severity != "info" || len(apex.Services) != 0 ||
		strings.HasPrefix(apex.Vulnerabilities[0].Desc, "Affected") {
		t.Errorf("a finding about a name: %+v", apex)
	}
	if six.IP != "2001:db8::10" || len(six.Hostnames) != 0 || six.Services[0].Port != 53 || six.Services[0].Protocol != "udp" {
		t.Errorf("a service of an address of version 6: %+v", six)
	}
	if empty := Build(nil, nil); len(empty.Hosts) != 0 || empty.NoHost != 0 {
		t.Errorf("no findings: %+v", empty)
	}
}

// The CSV has a row for each vulnerability under the names Faraday's
// importer reads, with lists as that importer reads them, and what is
// sent says the same as the CSV.
func TestWriteCSV(t *testing.T) {
	r := report(t)
	var written bytes.Buffer
	if err := r.WriteCSV(&written); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(written.String(), "Pat Example") {
		t.Errorf("the file names a person:\n%s", written.String())
	}
	rows, err := csv.NewReader(&written).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 7 || strings.Join(rows[0], ",") != "target,hostnames,port,protocol,service_name,name,desc,severity,"+
		"resolution,refs,cve,external_id,status,confirmed,tags" {
		t.Fatalf("%d rows under %v", len(rows), rows[0])
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[name] = i
	}
	get := func(row int, name string) string { return rows[row][col[name]] }
	if get(1, "target") != "198.51.100.7" || get(1, "hostnames") != "[]" || get(1, "port") != "3389" ||
		get(1, "protocol") != "tcp" || get(1, "service_name") != "unknown" || get(1, "severity") != "med" ||
		get(1, "refs") != `["https://attack.mitre.org/techniques/T1133/","https://attack.mitre.org/techniques/T1021/001/"]` ||
		get(1, "cve") != "[]" || get(1, "confirmed") != "False" || get(1, "status") != "open" || get(1, "tags") != `["amass"]` {
		t.Errorf("a vulnerability of a service: %v", rows[1])
	}
	// a host's own vulnerabilities come before those of its services
	if get(2, "target") != "www.acme.example" || get(2, "port") != "" || get(2, "protocol") != "" ||
		get(2, "hostnames") != `["www.acme.example"]` || get(3, "port") != "443" || get(3, "cve") != `["CVE-2021-23017"]` ||
		!strings.Contains(get(3, "desc"), `"off by one"`) || !strings.Contains(get(5, "desc"), "Two lines:\nthe second") {
		t.Errorf("a host's rows: %v\n%v", rows[2], rows[3])
	}
	for _, row := range rows[1:] {
		var cell []string
		for _, name := range []string{"hostnames", "refs", "cve", "tags"} {
			if err := json.Unmarshal([]byte(row[col[name]]), &cell); err != nil {
				t.Errorf("%s is not a list: %q", name, row[col[name]])
			}
		}
		if row[col["name"]] == "" || row[col["desc"]] == "" || row[col["target"]] == "" {
			t.Errorf("a row Faraday would not read as a vulnerability: %v", row)
		}
	}
	written.Reset()
	if err := (Report{}).WriteCSV(&written); err != nil || strings.Count(written.String(), "\n") != 1 {
		t.Errorf("no findings: %q, %v", written.String(), err)
	}
	if list(nil) != "[]" || list([]string{`a "b"`, "<c>"}) != `["a \"b\"","<c>"]` {
		t.Errorf("a list: %s", list([]string{`a "b"`, "<c>"}))
	}
}

// TestSample writes the CSV and the hosts that are sent into the
// directory AMASS_FARADAY_SAMPLE names, to check that Faraday's own
// importer reads the first as the second.
func TestSample(t *testing.T) {
	dir := os.Getenv("AMASS_FARADAY_SAMPLE")
	if dir == "" {
		t.Skip("AMASS_FARADAY_SAMPLE is not set")
	}
	r := report(t)
	var written bytes.Buffer
	if err := r.WriteCSV(&written); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "amass.csv"), written.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts, err := json.MarshalIndent(r.Hosts, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts.json"), hosts, 0o600); err != nil {
		t.Fatal(err)
	}
}

// server stands in for a Faraday: an account, a workspace, and what was
// imported into it.
type server struct {
	second   bool
	calls    []string
	imported []map[string]any
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.calls = append(s.calls, r.Method+" "+r.URL.Path)
	session, _ := r.Cookie("faraday_session")
	token := r.Header.Get("Authorization") == "Token t0ken"
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.URL.Path == "/_api/login" && r.Method == http.MethodPost:
		var account map[string]string
		if json.Unmarshal(body, &account) != nil || account["email"] != "amass" || account["password"] != "p4ss" {
			http.Error(w, `{"response":{"errors":["Invalid credentials"]}}`, http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "faraday_session", Value: "s1", Path: "/"})
		if s.second {
			w.WriteHeader(http.StatusAccepted)
		}
		_, _ = io.WriteString(w, `{"meta":{"code":200}}`)
	case r.URL.Path == "/_api/v3/token" && session != nil && session.Value == "s1":
		_, _ = io.WriteString(w, "\"t0ken\"\n")
	case !token || session != nil:
		// a request that is not signed in, or that carries the session
		// signing in opened
		http.Error(w, "", http.StatusUnauthorized)
	case r.URL.Path == "/_api/v3/ws/q1_external" && r.Method == http.MethodGet:
		_, _ = io.WriteString(w, `{"name":"q1_external"}`)
	case r.URL.Path == "/_api/v3/ws/q1_external/bulk_create" && r.Method == http.MethodPost:
		var sent map[string]any
		if json.Unmarshal(body, &sent) != nil || sent["hosts"] == nil || sent["command"] == nil {
			http.Error(w, `{"message":"hosts: Missing data for required field."}`, http.StatusBadRequest)
			return
		}
		s.imported = append(s.imported, sent)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"message":"Created","command_id":17}`)
	default:
		http.NotFound(w, r)
	}
}

// The client signs in as Faraday's own command line does, asks for a
// token, and sends the hosts with it; a check changes nothing. What goes
// wrong is said without the password or the token.
func TestClient(t *testing.T) {
	s := &server{}
	ts := httptest.NewServer(s)
	defer ts.Close()
	ctx := context.Background()
	settings := map[string]string{"url": ts.URL + "/", "workspace": "q1_external"}
	c, err := New(settings, "amass", "p4ss")
	if err != nil {
		t.Fatal(err)
	}
	if c.Label() != "Faraday workspace q1_external" {
		t.Errorf("the label: %q", c.Label())
	}
	if err := c.Check(ctx); err != nil || len(s.imported) != 0 {
		t.Fatalf("a check: %v, %d imports", err, len(s.imported))
	}
	if strings.Join(s.calls, "; ") != "POST /_api/login; GET /_api/v3/token; GET /_api/v3/ws/q1_external" {
		t.Errorf("the requests of a check: %v", s.calls)
	}
	at := time.Date(2026, 12, 13, 15, 4, 5, 0, time.UTC)
	id, err := c.Send(ctx, report(t), at, "export faraday -org \"Acme Example\"")
	if err != nil || id != 17 || len(s.imported) != 1 {
		t.Fatalf("a report sent: %d, %v, %d imports", id, err, len(s.imported))
	}
	sent := s.imported[0]
	command := sent["command"].(map[string]any)
	hosts := sent["hosts"].([]any)
	first := hosts[0].(map[string]any)
	if len(hosts) != 4 || first["ip"] != "198.51.100.7" || first["os"] != "unknown" || first["mac"] != nil ||
		command["tool"] != "amass" || command["user"] != "amass" || command["import_source"] != "report" ||
		command["start_date"] != "2026-12-13T15:04:05.000000" || command["params"] != "export faraday -org \"Acme Example\"" {
		t.Errorf("what was sent: %v\n%v", command, first)
	}
	vuln := first["services"].([]any)[0].(map[string]any)["vulnerabilities"].([]any)[0].(map[string]any)
	if vuln["confirmed"] != false || vuln["type"] != "Vulnerability" || vuln["data"] != nil || vuln["easeofresolution"] != nil ||
		vuln["cvss3"].(map[string]any)["base_score"] != nil || len(vuln["impact"].(map[string]any)) != 4 {
		t.Errorf("a vulnerability as it was sent: %v", vuln)
	}
	if id, err := c.Send(ctx, Report{}, at, ""); err != nil || id != 17 || s.imported[1]["hosts"] == nil {
		t.Errorf("an empty report: %d, %v", id, err)
	}

	for name, c := range map[string]struct {
		settings       map[string]string
		user, password string
		want, without  string
	}{
		"a wrong password":    {settings, "amass", "wrong", "signing in to Faraday", "wrong"},
		"no such workspace":   {map[string]string{"url": ts.URL, "workspace": "other"}, "amass", "p4ss", "has no workspace other", "p4ss"},
		"a Faraday not there": {map[string]string{"url": "http://127.0.0.1:1", "workspace": "q1_external"}, "amass", "p4ss", "did not answer", "p4ss"},
	} {
		client, err := New(c.settings, c.user, c.password)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.Check(ctx); err == nil || !strings.Contains(err.Error(), c.want) ||
			strings.Contains(err.Error(), c.without) || strings.Contains(err.Error(), "t0ken") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := client.Send(ctx, report(t), at, ""); err == nil {
			t.Errorf("%s: a report was sent", name)
		}
	}
	s.second = true
	if err := c.Check(ctx); err == nil || !strings.Contains(err.Error(), "second factor") {
		t.Errorf("an account with a second factor: %v", err)
	}
	if len(s.imported) != 2 {
		t.Errorf("%d imports", len(s.imported))
	}
}

// The settings are where Faraday is and the workspace's name; the
// address is https, and the account is not a setting.
func TestNew(t *testing.T) {
	ok := map[string]string{"url": "https://faraday.example/", "workspace": "q1_external"}
	if _, err := New(ok, "u", "p"); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		settings       map[string]string
		user, password string
		want           string
	}{
		"nothing":            {nil, "u", "p", "needs url and workspace"},
		"no workspace":       {map[string]string{"url": "https://faraday.example"}, "u", "p", "needs url and workspace"},
		"http":               {map[string]string{"url": "http://faraday.example", "workspace": "q1"}, "u", "p", "must be https"},
		"a path, not a name": {map[string]string{"url": "https://faraday.example", "workspace": "a/b"}, "u", "p", "is not a workspace's name"},
		"capitals":           {map[string]string{"url": "https://faraday.example", "workspace": "Q1"}, "u", "p", "is not a workspace's name"},
		"no password":        {ok, "u", "", "amass secrets set -set export Faraday username"},
		"no user":            {ok, "", "p", "amass secrets set -set export Faraday username"},
	} {
		if _, err := New(c.settings, c.user, c.password); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if strings.Join(Settings(), ",") != "url,workspace" {
		t.Errorf("the settings: %v", Settings())
	}
}
