// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
)

// MaxResponseHeaders is the most bytes of response headers a client that
// fetches collected addresses takes: whoever answers decides what it sends,
// and Go's own limit is ten megabytes for each response.
const MaxResponseHeaders = 1 << 20

// IsTimeout reports whether err is a timeout of any kind: a deadline, a
// network timeout, or one net/http reports without a typed error (the TLS
// handshake or the wait for the response headers).
func IsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "TLS handshake timeout") || strings.Contains(msg, "timeout awaiting response headers")
}
