// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

// ProbeOutcome classifies an active probe's error (et.ProbeAnswered when
// there is none). A refused connection is a closed port and a timeout while
// connecting is a port that does not answer, both ordinary results; a
// timeout after the connection was made is the target or the network
// falling behind.
func ProbeOutcome(err error) int {
	if err == nil {
		return et.ProbeAnswered
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return et.ProbeRefused
	}

	var op *net.OpError
	dialing := errors.As(err, &op) && op.Op == "dial"
	if isTimeout(err) {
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

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	// net/http reports these without a typed error
	msg := err.Error()
	return strings.Contains(msg, "TLS handshake timeout") || strings.Contains(msg, "timeout awaiting response headers")
}

// RecordProbe counts an active probe in the session's network use, by the
// plugin that sent it, and logs one that timed out after connecting, the
// outcome a burst of probes causes. target names the host and port, never a
// URL's query.
func RecordProbe(e *et.Event, target string, err error, took time.Duration) {
	if e == nil || e.Session == nil {
		return
	}
	outcome := ProbeOutcome(err)
	source := limitCaller()
	et.NetUsageFrom(e.Session.Ctx()).Probed(source, outcome, took)
	if outcome != et.ProbeTimedOut || e.Session.Done() {
		return
	}

	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	e.Session.Log().Info("probe timed out", "source", source, "target", target, "error", err.Error(),
		"took", took.Round(time.Millisecond).String())
}
