// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// Each kind's values are matched however a tool writes them, and a value
// that is not of the kind is not taken for one.
func TestKeys(t *testing.T) {
	for _, c := range []struct {
		kind     Kind
		in, want string
	}{
		{Name, " WWW.Acme.Example. ", "www.acme.example"},
		{Name, "web-01", ""},
		{Name, "198.51.100.7", ""},
		{Name, "bad name.acme.example", ""},
		{Domain, "Acme.Example", "acme.example"},
		{Address, "198.51.100.7/24", "198.51.100.7"},
		{Address, "[2001:DB8::1]", "2001:db8::1"},
		{Address, "::ffff:198.51.100.7", "198.51.100.7"},
		{Address, "www.acme.example", ""},
		{Network, "198.51.100.77/24", "198.51.100.0/24"},
		{Network, "198.51.100.7", ""},
		{ASN, "as64496", "64496"},
		{ASN, "64496", "64496"},
		{ASN, "AS-ACME", ""},
		{Certificate, "0A:1B:2c", "a1b2c"},
		{Certificate, "0x0a1b2c", "a1b2c"},
		{Certificate, "not hex", ""},
		{Service, "www.acme.example:443", "www.acme.example:tcp:443"},
		{Service, "WWW.acme.example:UDP:53", "www.acme.example:udp:53"},
		{Service, "tcp://198.51.100.7:22/", "198.51.100.7:tcp:22"},
		{Service, "[2001:db8::1]:443", "2001:db8::1:tcp:443"},
		{Service, "www.acme.example", ""},
		{URL, "HTTPS://WWW.Acme.Example:443/Login/?next=1#top", "https://www.acme.example/Login"},
		{URL, "http://www.acme.example:8080", "http://www.acme.example:8080"},
		{URL, "ftp://www.acme.example/", ""},
		{Bucket, "s3://Acme-Backups/2026/", "acme-backups"},
		{Account, " 0000-1111-2222 ", "0000-1111-2222"},
		{Account, "pat@acme.example", ""},
		{Software, "Nginx 1.24.0", "nginx"},
		{Software, "Apache HTTP Server", "apache http server"},
		{App, " ABCDE12345.com.Example.App ", "abcde12345.com.example.app"},
		{App, "com.example.app", "com.example.app"},
		{App, "Example App", ""},
		{App, "https://www.acme.example/app", ""},
		{Organization, "The Acme Example Co., Inc.", "acme example"},
		{Organization, "ACME EXAMPLE", "acme example"},
		{Organization, "Inc.", ""},
	} {
		got, ok := Key(c.kind, c.in)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("Key(%s, %q) = %q, %v; want %q", c.kind, c.in, got, ok, c.want)
		}
	}
	if len(Kinds()) != 13 || OAMType(Network) != "Netblock" || !Approximate(Software) || Approximate(Name) {
		t.Errorf("kinds: %v", Kinds())
	}
}

const sheet = `Hostname,IP Address,Status,Company,Port,Serial Number,Software,Version
www.acme.example,198.51.100.7,Active,"Acme Example, Inc.",443,0A:1B,Nginx,1.24
old.acme.example,198.51.100.9,Retired,Acme Example,,,,
"mail.acme.example; mx.acme.example",198.51.100.8 198.51.100.10,active,,,,,
web-01,,active,,,,,
,,active,Acme Holdings Ltd,,,,
www.acme.example,198.51.100.70,active,,,,,
`

// A spreadsheet's columns are found by their headers; a row names every
// asset its cells hold, a host with a port names a service, an address
// beside a name is where the name points, and an organization alone is an
// asset. An asset in two rows is listed once.
func TestReadCSV(t *testing.T) {
	f, err := Read(strings.NewReader("\xef\xbb\xbf"+sheet), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.Rows != 6 || f.Unread != 1 {
		t.Errorf("%d rows, %d unread", f.Rows, f.Unread)
	}
	by := map[string]Item{}
	for _, it := range f.Items {
		by[string(it.Kind)+" "+it.Key] = it
	}
	www := by["name www.acme.example"]
	if www.Row != 2 || strings.Join(www.Addresses, " ") != "198.51.100.7 198.51.100.70" ||
		www.Owner != "Acme Example, Inc." || strings.Join(www.Statuses, ",") != "active" || www.Label != "www.acme.example" {
		t.Errorf("www: %+v", www)
	}
	for _, want := range []string{"address 198.51.100.7", "service www.acme.example:tcp:443",
		"service 198.51.100.7:tcp:443", "certificate a1b", "software nginx", "name mail.acme.example",
		"name mx.acme.example", "address 198.51.100.10", "organization acme holdings", "name old.acme.example"} {
		if _, ok := by[want]; !ok {
			t.Errorf("no item %q in %v", want, keysOf(by))
		}
	}
	if by["software nginx"].Version != "1.24" || by["name old.acme.example"].Statuses[0] != "retired" ||
		len(by["name mx.acme.example"].Addresses) != 2 {
		t.Errorf("attributes: %+v %+v", by["software nginx"], by["name mx.acme.example"])
	}
	if _, ok := by["organization acme example"]; ok {
		t.Error("an owner beside an asset was read as an asset")
	}
	if strings.Join(f.Columns["name"], ",") != "Hostname" || strings.Join(f.Columns["owner"], ",") != "Company" ||
		strings.Join(f.Columns["certificate"], ",") != "Serial Number" {
		t.Errorf("columns: %v", f.Columns)
	}
}

func keysOf(m map[string]Item) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// JSON is read as an array, as an object that holds one, or an object a
// line; a field that is an object is read as what it displays; and the
// plain layout of a kind and an asset is read in either format.
func TestReadJSONAndPlain(t *testing.T) {
	for name, text := range map[string]string{
		"array":   `[{"dns_name":"www.acme.example","address":"198.51.100.7/24","tenant":{"id":3,"name":"Acme Example"},"status":{"value":"active","label":"Active"}}]`,
		"wrapped": `{"count":1,"results":[{"dns_name":"www.acme.example","address":"198.51.100.7/24","tenant":{"id":3,"name":"Acme Example"},"status":{"value":"active","label":"Active"}}]}`,
		"lines":   `{"dns_name":"www.acme.example","address":"198.51.100.7/24","tenant":{"name":"Acme Example"},"status":{"value":"active"}}` + "\n",
	} {
		f, err := Read(strings.NewReader(text), "", nil)
		if err != nil || len(f.Items) != 2 || f.Rows != 1 {
			t.Fatalf("%s: %+v, %v", name, f, err)
		}
		var host Item
		for _, it := range f.Items {
			if it.Kind == Name {
				host = it
			}
		}
		if host.Key != "www.acme.example" || host.Addresses[0] != "198.51.100.7" || host.Owner != "Acme Example" ||
			host.Statuses[0] != "active" || host.Row != 1 {
			t.Errorf("%s: %+v", name, host)
		}
	}

	f, err := Read(strings.NewReader("kind,asset,addresses,owner\nname,www.acme.example,198.51.100.7,Acme\n"+
		"asn,AS64496,,\nbucket,acme-backups,,\nnonsense,x,,\n"), FormatCSV, nil)
	if err != nil || len(f.Items) != 4 || f.Unread != 1 {
		t.Fatalf("plain: %+v, %v", f, err)
	}
	if f.Items[0].Kind != Name || f.Items[0].Addresses[0] != "198.51.100.7" || f.Items[2].Key != "64496" {
		t.Errorf("plain: %+v", f.Items)
	}
}

// Columns the user names are used in place of those found, and a file with
// none that is known, a column that is not there and a format that is not
// read are refused.
func TestReadColumnsAndRefusals(t *testing.T) {
	cols, err := ParseColumns("name=Asset Tag, owner = Dept")
	if err != nil || cols["name"] != "Asset Tag" || cols["owner"] != "Dept" {
		t.Fatalf("ParseColumns: %v, %v", cols, err)
	}
	f, err := Read(strings.NewReader("Asset Tag,Dept,hostname\nwww.acme.example,Acme,other.acme.example\n"), "", cols)
	if err != nil || len(f.Items) != 1 || f.Items[0].Key != "www.acme.example" || f.Items[0].Owner != "Acme" {
		t.Errorf("named columns: %+v, %v", f, err)
	}

	for name, err := range map[string]error{
		"a role that is not one": second(ParseColumns("colour=Red")),
		"no header":              second(ParseColumns("name")),
		"a missing column":       second(Read(strings.NewReader("a,b\n1,2\n"), "", map[string]string{"name": "Host"})),
		"no known column":        second(Read(strings.NewReader("a,b\n1,2\n"), "", nil)),
		"an unknown format":      second(Read(strings.NewReader("a,b\n"), "xml", nil)),
		"broken JSON":            second(Read(strings.NewReader(`[{"name":`), "", nil)),
		"an empty file":          second(Read(strings.NewReader(""), "", nil)),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// The comparison gives the three kinds of difference, leaves out what is
// outside the subject and what Amass has not seen lately, and compares
// only the kinds the inventory lists.
func TestReconcile(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	recent, old := now.AddDate(0, 0, -2), now.AddDate(0, 0, -90)
	held := Held{
		Domains:  []string{"acme.example"},
		Networks: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		Owners:   []string{"Acme Example Inc"},
		Items: []Item{
			{Kind: Domain, Key: "acme.example", Label: "acme.example", Type: "FQDN", ID: "1", LastSeen: recent},
			{Kind: Name, Key: "acme.example", Label: "acme.example", Type: "FQDN", ID: "1", LastSeen: recent},
			{Kind: Name, Key: "www.acme.example", Label: "www.acme.example", Type: "FQDN", ID: "2", LastSeen: recent,
				Addresses: []string{"203.0.113.5"}},
			{Kind: Name, Key: "old.acme.example", Label: "old.acme.example", Type: "FQDN", ID: "3", LastSeen: recent},
			{Kind: Name, Key: "vpn.acme.example", Label: "vpn.acme.example", Type: "FQDN", ID: "4", LastSeen: recent},
			{Kind: Name, Key: "gone.acme.example", Label: "gone.acme.example", Type: "FQDN", ID: "5", LastSeen: old},
			{Kind: Name, Key: "stale.acme.example", Label: "stale.acme.example", Type: "FQDN", ID: "6", LastSeen: old},
			{Kind: Name, Key: "shop.acme.example", Label: "shop.acme.example", Type: "FQDN", ID: "7", LastSeen: recent},
			{Kind: Address, Key: "203.0.113.5", Label: "203.0.113.5", Type: "IPAddress", ID: "8", LastSeen: recent,
				Derived: true},
			{Kind: Certificate, Key: "a1b", Alt: []string{"ffee"}, Label: "a1b", Type: "TLSCertificate", ID: "9",
				LastSeen: recent},
			{Kind: URL, Key: "https://www.acme.example/login", Label: "https://www.acme.example/login", Type: "URL",
				ID: "10", LastSeen: recent},
		},
	}
	inv, err := Read(strings.NewReader(`hostname,ip,status,company,public_key_sha256
acme.example,,active,Acme Example,
www.acme.example,198.51.100.7,active,"Acme Example, Inc.",FF:EE
old.acme.example,,retired,,
gone.acme.example,,active,,
missing.acme.example,198.51.100.50,active,,
elsewhere.other.example,192.0.2.9,active,,
shop.acme.example,,active,Other Holdings LLC,
retired-and-gone.acme.example,,decommissioned,,
`), "", nil)
	if err != nil {
		t.Fatal(err)
	}

	diffs, sum := Reconcile(inv, held, Options{Since: now.AddDate(0, 0, -30)})
	got := map[string]export.Difference{}
	for _, d := range diffs {
		if d.Schema != export.DifferenceSchema {
			t.Errorf("no schema: %+v", d)
		}
		got[d.Difference+" "+d.Reason+" "+d.Kind+" "+d.Asset] = d
	}
	want := []string{
		"disagreement addresses_differ name www.acme.example",
		"disagreement retired_but_seen name old.acme.example",
		"disagreement owner_differs name shop.acme.example",
		"unknown_to_inventory  name vpn.acme.example",
		"not_seen not_since name gone.acme.example",
		"not_seen never name missing.acme.example",
	}
	for _, w := range want {
		if _, ok := got[w]; !ok {
			t.Errorf("no difference %q", w)
		}
	}
	if len(diffs) != len(want) {
		for _, d := range diffs {
			t.Logf("%s %s %s %s", d.Difference, d.Reason, d.Kind, d.Asset)
		}
		t.Errorf("%d differences, want %d", len(diffs), len(want))
	}
	if d := got["disagreement addresses_differ name www.acme.example"]; d.Inventory != "198.51.100.7" ||
		d.Amass != "203.0.113.5" || d.AssetID != "2" || d.Row != 3 || d.Approximate {
		t.Errorf("addresses differ: %+v", d)
	}
	if d := got["disagreement owner_differs name shop.acme.example"]; !d.Approximate ||
		d.Inventory != "Other Holdings LLC" || d.Amass != "Acme Example Inc" {
		t.Errorf("owner differs: %+v", d)
	}
	if d := got["unknown_to_inventory  name vpn.acme.example"]; d.Row != 0 || d.AssetType != "FQDN" || d.LastSeen == "" {
		t.Errorf("unknown: %+v", d)
	}
	if diffs[0].Difference != export.DifferenceDisagree || diffs[len(diffs)-1].Difference != export.DifferenceNotSeen {
		t.Errorf("order: %v first, %v last", diffs[0].Difference, diffs[len(diffs)-1].Difference)
	}
	// the certificate is known by its key's hash; URLs are not in the
	// inventory, so the one Amass holds is not called unknown
	if sum.Rows != 8 || sum.Outside != 1 || sum.Stale != 1 || sum.Agree != 3 ||
		len(sum.Skipped) != 1 || sum.Skipped[0] != URL || sum.Differences[export.DifferenceDisagree] != 3 {
		t.Errorf("summary: %+v", sum)
	}

	// with no time to compare with, what is stored counts as seen
	all, _ := Reconcile(inv, held, Options{})
	for _, d := range all {
		if d.Reason == export.ReasonNotSince {
			t.Errorf("not seen since no time: %+v", d)
		}
	}
	// a status of the user's own says an asset is out of use
	custom, _ := Reconcile(inv, held, Options{Retired: []string{"active"}})
	n := 0
	for _, d := range custom {
		if d.Reason == export.ReasonRetired {
			n++
		}
	}
	if n < 3 {
		t.Errorf("%d retired-but-seen with a status of the user's own", n)
	}
}

// A product's version and a certificate's expiry are compared when both
// sides give them: a version written to fewer places or with a build
// after it is the same, and expiry times a day apart are the same.
func TestReconcileVersionsAndExpiry(t *testing.T) {
	expires := time.Date(2027, 3, 1, 23, 59, 59, 0, time.UTC)
	held := Held{Domains: []string{"acme.example"}, Items: []Item{
		{Kind: Software, Key: "nginx", Label: "nginx 1.18.0", Type: "ProductRelease", ID: "1",
			Versions: []string{"1.18.0", "1.20.1"}},
		{Kind: Software, Key: "openssh", Label: "OpenSSH", Type: "Product", ID: "2", Versions: []string{"8.9p1"}},
		{Kind: Software, Key: "exim", Label: "Exim", Type: "Product", ID: "3"},
		{Kind: Certificate, Key: "a1b", Label: "a1b", Type: "TLSCertificate", ID: "4", Expires: expires},
		{Kind: Certificate, Key: "c2d", Label: "c2d", Type: "TLSCertificate", ID: "5", Expires: expires},
		{Kind: Certificate, Key: "e3f", Label: "e3f", Type: "TLSCertificate", ID: "6"},
	}}
	inv, err := Read(strings.NewReader(`software,version,serial_number,Not After
nginx,1.18,,
OpenSSH,v9.6p1,,
Exim,4.96,,
,,0A:1B,2027-03-01
,,0C:2D,Mar  1 23:59:59 2028 GMT
,,0E:3F,2027-03-01
`), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	diffs, _ := Reconcile(inv, held, Options{})
	got := map[string]export.Difference{}
	for _, d := range diffs {
		got[d.Reason+" "+d.Asset] = d
	}
	if d, ok := got["version_differs OpenSSH"]; !ok || d.Inventory != "v9.6p1" || d.Amass != "8.9p1" || !d.Approximate {
		t.Errorf("a version that differs: %+v", d)
	}
	if d, ok := got["expiry_differs 0C:2D"]; !ok || d.Inventory != "2028-03-01" || d.Amass != "2027-03-01" ||
		d.Approximate {
		t.Errorf("an expiry that differs: %+v", d)
	}
	if len(diffs) != 2 {
		for _, d := range diffs {
			t.Logf("%s %s %s", d.Difference, d.Reason, d.Asset)
		}
		t.Errorf("%d differences, want 2", len(diffs))
	}
	if inv.Columns["expires"] == nil || strings.Join(inv.Columns["expires"], ",") != "Not After" {
		t.Errorf("the expiry column: %v", inv.Columns)
	}
}

// Dates are read as inventories and certificate tools write them, and a
// date with slashes, which reads two ways, is not.
func TestParseDateAndVersionOf(t *testing.T) {
	for in, want := range map[string]string{"2027-03-01": "2027-03-01T00:00:00Z",
		"2027-03-01T10:00:00-05:00": "2027-03-01T15:00:00Z", "Mar  1 23:59:59 2027 GMT": "2027-03-01T23:59:59Z",
		"1 Mar 2027": "2027-03-01T00:00:00Z", "March 1, 2027": "2027-03-01T00:00:00Z"} {
		if got, ok := ParseDate(in); !ok || got.Format(time.RFC3339) != want {
			t.Errorf("%q: %v %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "03/01/2027", "soon"} {
		if _, ok := ParseDate(in); ok {
			t.Errorf("%q was read as a date", in)
		}
	}
	for in, want := range map[string]string{"nginx 1.18.0": "1.18.0", "Apache httpd 2.4.62 (Unix)": "2.4.62 (Unix)",
		"OpenSSH": "", "3proxy": ""} {
		if got := VersionOf(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// What amass export inventory writes reads back with its versions and
// expiry, in its plain layout of a kind and an asset.
func TestExportedVersionsReadBack(t *testing.T) {
	var out bytes.Buffer
	if err := export.WriteAssets(&out, export.FormatCSV, []export.Asset{
		{Schema: export.AssetSchema, Kind: "software", Asset: "nginx", Version: "1.18.0, 1.20.1"},
		{Schema: export.AssetSchema, Kind: "certificate", Asset: "0A:1B", Expires: "2027-03-01T00:00:00Z"},
	}); err != nil {
		t.Fatal(err)
	}
	f, err := Read(&out, "", nil)
	if err != nil || len(f.Items) != 2 {
		t.Fatalf("%+v, %v", f, err)
	}
	if f.Items[0].Version != "1.18.0, 1.20.1" || !versionAmong(f.Items[0].Version, []string{"1.20.1"}) ||
		versionAmong(f.Items[0].Version, []string{"1.22.0"}) || f.Items[1].Expires.IsZero() {
		t.Errorf("read back: %+v", f.Items)
	}
}
