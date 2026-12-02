// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ssh_probes

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestProbeOutcome(t *testing.T) {
	refused := &dialError{err: errors.New("connection refused")}
	cases := []struct {
		name   string
		banner string
		err    error
		want   outcome
	}{
		{"no connection", "", refused, outcomeNoAnswer},
		{"wrapped dial error", "", errors.Join(errors.New("probe"), refused), outcomeNoAnswer},
		{"connected but not SSH", "", errors.New("ssh: handshake failed: EOF"), outcomeNotSSH},
		{"SSH without a usable key", "SSH-2.0-OpenSSH_9.6", errors.New("no common algorithm"), outcomeNoHostKey},
	}
	for _, c := range cases {
		if got := probeOutcome(c.banner, c.err); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, outcomeKeys[got], outcomeKeys[c.want])
		}
	}
}

// A refused port is dialed once and reported as a dial failure, not as a
// non-SSH service.
func TestHostKeysMarksDialFailure(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	var d net.Dialer
	var dials int
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dials++
		return d.DialContext(ctx, network, address)
	}

	banner, keys, err := hostKeys(context.Background(), dial, addr, 0)
	if len(keys) != 0 {
		t.Fatalf("got keys %v from a closed port", keys)
	}
	if dials != 1 {
		t.Fatalf("dialed a closed port %d times, want 1", dials)
	}
	if got := probeOutcome(banner, err); got != outcomeNoAnswer {
		t.Fatalf("got %s for a closed port, want no_answer (err %v)", outcomeKeys[got], err)
	}
}

// A listener that speaks something other than SSH is not_ssh.
func TestHostKeysMarksNonSSH(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			_ = c.Close()
		}
	}()

	var d net.Dialer
	banner, keys, err := hostKeys(context.Background(), d.DialContext, l.Addr().String(), 0)
	if len(keys) != 0 {
		t.Fatalf("got keys %v from a non-SSH service", keys)
	}
	if got := probeOutcome(banner, err); got != outcomeNotSSH {
		t.Fatalf("got %s for a non-SSH service, want not_ssh (err %v)", outcomeKeys[got], err)
	}
}

func TestSummaryMessage(t *testing.T) {
	var c [outcomeCount]int
	c[outcomeRecorded] = 2
	c[outcomeNoAnswer] = 7
	c[outcomeNotSSH] = 1
	c[outcomeReserved] = 40
	msg, attrs := summary(c)
	if msg != "SSH host keys recorded for 2 of 10 probed addresses" {
		t.Errorf("got %q", msg)
	}
	want := []any{"recorded", 2, "no_answer", 7, "not_ssh", 1, "reserved", 40}
	if len(attrs) != len(want) {
		t.Fatalf("got attrs %v, want %v", attrs, want)
	}
	for i := range want {
		if attrs[i] != want[i] {
			t.Fatalf("got attrs %v, want %v", attrs, want)
		}
	}

	var passive [outcomeCount]int
	passive[outcomePassive] = 5
	if msg, _ := summary(passive); !strings.Contains(msg, "active probing is off") {
		t.Errorf("passive session: got %q", msg)
	}
}
