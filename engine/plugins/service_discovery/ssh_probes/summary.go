// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ssh_probes

import (
	"errors"
	"strconv"
)

// outcome is what happened to one address the plugin was handed.
type outcome int

const (
	outcomeRecorded outcome = iota
	outcomeNoAnswer
	outcomeNotSSH
	outcomeNoHostKey
	outcomeStoreFailed
	outcomeAlreadyProbed
	outcomeReserved
	outcomePassive
	// outcomeHeld: a swept address that shows no host (sweep_probes)
	outcomeHeld
	outcomeCount
)

// probedOutcomes are the outcomes of addresses a connection was attempted to.
var probedOutcomes = []outcome{outcomeRecorded, outcomeNoAnswer, outcomeNotSSH, outcomeNoHostKey, outcomeStoreFailed}

// outcomeKeys name each outcome in the session summary.
var outcomeKeys = [outcomeCount]string{"recorded", "no_answer", "not_ssh", "no_host_key", "store_failed",
	"already_probed", "reserved", "passive", "held"}

// dialError marks a probe that could not connect.
type dialError struct{ err error }

func (d *dialError) Error() string { return d.err.Error() }
func (d *dialError) Unwrap() error { return d.err }

// probeOutcome classifies a probe that recorded no host key.
func probeOutcome(banner string, err error) outcome {
	var de *dialError
	switch {
	case banner != "":
		return outcomeNoHostKey
	case errors.As(err, &de):
		return outcomeNoAnswer
	default:
		return outcomeNotSSH
	}
}

// summary renders a session's counts as a log message and attributes.
func summary(c [outcomeCount]int) (string, []any) {
	var probed int
	for _, o := range probedOutcomes {
		probed += c[o]
	}

	var attrs []any
	for o, n := range c {
		if n > 0 {
			attrs = append(attrs, outcomeKeys[o], n)
		}
	}
	if probed == 0 && c[outcomePassive] > 0 {
		return "SSH host keys: none probed because active probing is off", attrs
	}

	return "SSH host keys recorded for " + strconv.Itoa(c[outcomeRecorded]) + " of " + strconv.Itoa(probed) + " probed addresses", attrs
}
