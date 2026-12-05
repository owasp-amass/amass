// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"errors"
	"net"
	"net/url"
	"syscall"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
)

// ProbeOutcome classifies an active probe's error (et.ProbeAnswered when
// there is none). A refused connection is a closed port and a timeout while
// connecting is a port that does not answer, both ordinary results; a
// timeout after the connection was made is the target or the network
// falling behind. A name whose address lookup failed or ran out of time was
// never connected to: the dial looks the name up within its own timeout, so
// a slow resolver looks like a port that does not answer unless it is told
// apart here.
func ProbeOutcome(err error) int {
	if err == nil {
		return et.ProbeAnswered
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return et.ProbeRefused
	}
	var lookup *net.DNSError
	if errors.As(err, &lookup) {
		return et.ProbeUnresolved
	}

	var op *net.OpError
	dialing := errors.As(err, &op) && op.Op == "dial"
	if amassnet.IsTimeout(err) {
		if dialing {
			return et.ProbeNoAnswer
		}
		return et.ProbeTimedOut
	}
	if dialing {
		// no route, unreachable network and the like
		return et.ProbeNoAnswer
	}
	return et.ProbeFailed
}

// RecordProbe counts an active probe in the session's network use, by the
// plugin that sent it, and logs one that timed out after connecting, the
// outcome a burst of probes causes, and one whose name was not resolved,
// which no connection was tried for. target names the host and port, never
// a URL's query.
func RecordProbe(e *et.Event, target string, err error, took time.Duration) {
	if e == nil || e.Session == nil {
		return
	}
	outcome := ProbeOutcome(err)
	source := pluginCaller()
	et.NetUsageFrom(e.Session.Ctx()).Probed(source, outcome, took)
	if (outcome != et.ProbeTimedOut && outcome != et.ProbeUnresolved) || e.Session.Done() {
		return
	}

	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	attrs := []any{"source", source, "target", target, "error", err.Error(),
		"took", took.Round(time.Millisecond).String()}
	if outcome == et.ProbeUnresolved {
		e.Session.Log().Info("probe target was not resolved", attrs...)
		return
	}
	e.Session.Log().Info("probe timed out", attrs...)
}
