// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

func TestProbeOutcome(t *testing.T) {
	dial := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }
	read := func(err error) error { return &net.OpError{Op: "read", Net: "tcp", Err: err} }
	wrapped := func(err error) error { return &url.Error{Op: "Get", URL: "https://www.example.com:8443", Err: err} }

	for name, c := range map[string]struct {
		err  error
		want int
	}{
		"none":            {nil, et.ProbeAnswered},
		"refused":         {wrapped(dial(os.NewSyscallError("connect", syscall.ECONNREFUSED))), et.ProbeRefused},
		"dial timeout":    {wrapped(dial(os.ErrDeadlineExceeded)), et.ProbeNoAnswer},
		"no route":        {dial(os.NewSyscallError("connect", syscall.EHOSTUNREACH)), et.ProbeNoAnswer},
		"read timeout":    {read(os.ErrDeadlineExceeded), et.ProbeTimedOut},
		"header timeout":  {wrapped(errors.New("net/http: timeout awaiting response headers")), et.ProbeTimedOut},
		"tls timeout":     {wrapped(errors.New("net/http: TLS handshake timeout")), et.ProbeTimedOut},
		"context expired": {wrapped(context.DeadlineExceeded), et.ProbeTimedOut},
		"reset":           {read(os.NewSyscallError("read", syscall.ECONNRESET)), et.ProbeFailed},
		"lookup timeout": {wrapped(dial(&net.DNSError{Err: "i/o timeout", Name: "www.example.com", IsTimeout: true})),
			et.ProbeUnresolved},
		"no such host": {&net.DNSError{Err: "no such host", Name: "www.example.com", IsNotFound: true},
			et.ProbeUnresolved},
	} {
		if got := ProbeOutcome(c.err); got != c.want {
			t.Errorf("%s: ProbeOutcome = %d, want %d", name, got, c.want)
		}
	}
}

// Only a probe that timed out after connecting, or whose name was not
// resolved, is logged, with its target.
func TestRecordProbeLogsTimeouts(t *testing.T) {
	sess := plugintest.NewSession(t)
	var buf bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&buf, nil)))
	e := &et.Event{Session: sess}

	RecordProbe(e, "www.example.com:443", errors.New("net/http: timeout awaiting response headers"), 8*time.Second)
	RecordProbe(e, "www.example.com:22", &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}, 2*time.Second)
	RecordProbe(e, "www.example.com:80", nil, time.Millisecond)
	RecordProbe(e, "www.example.com:8443", &net.OpError{Op: "dial", Err: &net.DNSError{Err: "i/o timeout",
		Name: "www.example.com", IsTimeout: true}}, 2*time.Second)

	out := buf.String()
	if strings.Count(out, "probe timed out") != 1 || !strings.Contains(out, "target=www.example.com:443") {
		t.Errorf("log = %s", out)
	}
	if strings.Count(out, "probe target was not resolved") != 1 ||
		!strings.Contains(out, "target=www.example.com:8443") {
		t.Errorf("a probe whose name was not resolved is not logged once: %s", out)
	}
}
