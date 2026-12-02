// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// WhoisQuery sends one query to a WHOIS-style server at addr (host:port) over
// TCP and returns its answer, read until the server closes the connection or
// maxBytes have arrived (0 for no limit). The context bounds the exchange; the
// connection itself is dialed within dialTimeout, and never to an internal
// address (NewPublicDialContext).
func WhoisQuery(ctx context.Context, addr, query string, dialTimeout time.Duration, maxBytes int64) (string, error) {
	conn, err := NewPublicDialContext(dialTimeout)(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("failed to connect to the WHOIS server %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	if _, err := io.WriteString(conn, query); err != nil {
		return "", fmt.Errorf("failed to send the query to the WHOIS server %s: %w", addr, err)
	}

	var r io.Reader = conn
	if maxBytes > 0 {
		r = io.LimitReader(conn, maxBytes)
	}
	data, err := io.ReadAll(r)
	if err != nil && len(data) == 0 {
		return "", fmt.Errorf("failed to read the answer of the WHOIS server %s: %w", addr, err)
	}
	return string(data), nil
}

// ErrWhoisPort is the error for a connection a WHOIS referral would have
// made to a port that is not a WHOIS port.
var ErrWhoisPort = errors.New("refused to connect to a port that is not a WHOIS port")

// whoisPorts are the ports a WHOIS referral may name: WHOIS and RWhois.
var whoisPorts = map[string]bool{"43": true, "4321": true}

// WhoisDialer dials for a WHOIS client that goes where its answers refer it.
// A referral's server and port are text in an answer, written by whoever
// wrote the record, so the dialer connects only to the WHOIS and RWhois
// ports, refuses internal addresses as NewPublicDialContext does, and ends
// what is read from each connection at MaxBytes (when positive): a referral
// cannot reach a service inside the engine's network, and an answer cannot
// go on without end. Its Dial method is the one such clients take in place
// of a net.Dialer.
type WhoisDialer struct {
	// Ctx ends a dial when it is done; nil is context.Background.
	Ctx context.Context
	// Timeout bounds each dial.
	Timeout time.Duration
	// MaxBytes is the most read from one connection.
	MaxBytes int64
}

// Dial connects to address (host:port) for one WHOIS query.
func (d WhoisDialer) Dial(network, address string) (net.Conn, error) {
	if _, port, err := net.SplitHostPort(address); err != nil || !whoisPorts[port] {
		return nil, fmt.Errorf("%w: %s", ErrWhoisPort, address)
	}

	ctx := d.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := NewPublicDialContext(d.Timeout)(ctx, network, address)
	if err != nil || d.MaxBytes <= 0 {
		return conn, err
	}
	return &cappedConn{Conn: conn, left: d.MaxBytes}, nil
}

// cappedConn is a connection whose reads end, as at the end of the stream,
// once left bytes were read.
type cappedConn struct {
	net.Conn
	left int64
}

func (c *cappedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= int64(n)
	return n, err
}
