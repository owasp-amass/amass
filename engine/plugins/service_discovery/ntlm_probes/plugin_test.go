// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ntlm_probes

import (
	"testing"

	"github.com/owasp-amass/open-asset-model/platform"
)

// Only the services that can be asked for an NTLM challenge are: the mail,
// RDP, SMB and MS-SQL services, and web services whose headers offer NTLM.
func TestProtocolOf(t *testing.T) {
	ntlm := map[string][]string{"Www-Authenticate": {"NTLM"}}
	basic := map[string][]string{"Www-Authenticate": {"Basic realm=x"}}
	for _, tc := range []struct {
		serv *platform.Service
		want string
	}{
		{&platform.Service{Type: "rdp"}, "rdp"},
		{&platform.Service{Type: "smb"}, "smb"},
		{&platform.Service{Type: "mssql"}, "mssql"},
		{&platform.Service{Type: "smtp"}, "smtp"},
		{&platform.Service{Type: "imap"}, "imap"},
		{&platform.Service{Type: "pop3"}, "pop3"},
		{&platform.Service{Type: "web-service", Attributes: ntlm}, "http"},
		{&platform.Service{Type: "web-service", Attributes: basic}, ""},
		{&platform.Service{Type: "ssh"}, ""},
		{&platform.Service{Type: "tls"}, ""},
	} {
		if got := protocolOf(tc.serv); got != tc.want {
			t.Errorf("protocolOf(%s) = %q, want %q", tc.serv.Type, got, tc.want)
		}
	}
}
