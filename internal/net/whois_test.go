// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// whoisServer answers each connection with the query it read, upper-cased,
// then closes it.
func whoisServer(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadString('\n')
			_, _ = conn.Write([]byte(strings.ToUpper(line) + "rest of the answer\n"))
			_ = conn.Close()
		}
	}()
	return ln.Addr().String()
}

func TestWhoisQuery(t *testing.T) {
	addr := whoisServer(t)
	ctx, cancel := context.WithTimeout(WithInternalDestinations(context.Background()), 5*time.Second)
	defer cancel()

	// A server inside the engine's network is never asked.
	if _, err := WhoisQuery(context.Background(), addr, "x\n", time.Second, 0); !errors.Is(err, ErrInternalAddress) {
		t.Errorf("a query to a loopback server gave %v, want ErrInternalAddress", err)
	}

	got, err := WhoisQuery(ctx, addr, "-i mnt-by EXAMPLE-MNT\r\n", time.Second, 0)
	if err != nil || got != "-I MNT-BY EXAMPLE-MNT\r\nrest of the answer\n" {
		t.Fatalf("WhoisQuery = %q, %v", got, err)
	}

	// The answer is cut at the byte limit.
	if got, err := WhoisQuery(ctx, addr, "abc\n", time.Second, 2); err != nil || got != "AB" {
		t.Errorf("limited answer = %q, %v", got, err)
	}

	// Nothing listening: an error.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	_ = ln.Close()
	if _, err := WhoisQuery(ctx, closed, "x\n", time.Second, 0); err == nil {
		t.Error("a closed port answered")
	}
}

// A referral names its server and port in text anyone may have written: the
// dialer goes to WHOIS ports only, never to an internal address, and reads
// no more than its limit.
func TestWhoisDialer(t *testing.T) {
	addr := whoisServer(t)
	local := WithInternalDestinations(context.Background())

	for _, bad := range []string{addr, "whois.example.com", "whois.example.com:80", "192.0.2.1:6379",
		"whois.example.com:whois"} {
		if conn, err := (WhoisDialer{Ctx: local, Timeout: time.Second}).Dial("tcp", bad); !errors.Is(err, ErrWhoisPort) {
			t.Errorf("%s: %v, want ErrWhoisPort", bad, err)
			if conn != nil {
				_ = conn.Close()
			}
		}
	}
	for _, internal := range []string{"127.0.0.1:43", "10.0.0.1:4321", "169.254.169.254:43"} {
		if conn, err := (WhoisDialer{Timeout: time.Second}).Dial("tcp", internal); !errors.Is(err, ErrInternalAddress) {
			t.Errorf("%s: %v, want ErrInternalAddress", internal, err)
			if conn != nil {
				_ = conn.Close()
			}
		}
	}

	// the test server's port stands in for the WHOIS port
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	whoisPorts[port] = true
	t.Cleanup(func() { delete(whoisPorts, port) })

	ask := func(d WhoisDialer) string {
		conn, err := d.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()

		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, "example.com\r\n"); err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if got := ask(WhoisDialer{Ctx: local, Timeout: time.Second}); got != "EXAMPLE.COM\r\nrest of the answer\n" {
		t.Errorf("answer = %q", got)
	}
	if got := ask(WhoisDialer{Ctx: local, Timeout: time.Second, MaxBytes: 5}); got != "EXAMP" {
		t.Errorf("an answer limited to 5 bytes = %q", got)
	}
	if _, err := (WhoisDialer{Timeout: time.Second}).Dial("tcp", addr); !errors.Is(err, ErrInternalAddress) {
		t.Errorf("a loopback server on a WHOIS port gave %v, want ErrInternalAddress", err)
	}
}
