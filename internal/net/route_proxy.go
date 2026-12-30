// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
)

// socksAuth returns the SOCKS user name and password: the proxy URL's, else
// the route's isolation key, so each enumeration gets its own Tor circuits.
func (r Route) socksAuth() (string, string) {
	if u := r.Proxy.User; u != nil {
		pass, _ := u.Password()
		return u.Username(), pass
	}
	if r.Isolation != "" {
		return r.Isolation, "amass"
	}
	return "", ""
}

// socks5Connect asks the SOCKS5 server on conn (RFC 1928, with RFC 1929
// user name and password authentication) to connect to address.
func socks5Connect(conn net.Conn, address, user, pass string) error {
	refused := func(why string) error {
		return fmt.Errorf("%w: the SOCKS proxy %s", ErrRouteRefused, why)
	}

	methods := []byte{0x00}
	if user != "" {
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("the SOCKS user name and password must be at most 255 bytes")
		}
		methods = append(methods, 0x02)
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return refused("did not take the greeting: " + err.Error())
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[0] != 0x05 {
		return refused("did not answer as SOCKS5")
	}
	switch reply[1] {
	case 0x00:
	case 0x02:
		if user == "" {
			return refused("asked for credentials, and the proxy URL has none")
		}

		auth := append([]byte{0x01, byte(len(user))}, user...)
		auth = append(append(auth, byte(len(pass))), pass...)
		if _, err := conn.Write(auth); err != nil {
			return refused("did not take the credentials: " + err.Error())
		}
		if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 0x00 {
			return refused("rejected the credentials")
		}
	default:
		return refused("accepts none of the offered authentication methods")
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port in %s", address)
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip = ip.Unmap(); ip.Is4() {
			req = append(req, 0x01)
		} else {
			req = append(req, 0x04)
		}
		req = append(req, ip.AsSlice()...)
	} else {
		if len(host) > 255 {
			return fmt.Errorf("the host name %s is too long for SOCKS", host)
		}
		req = append(append(req, 0x03, byte(len(host))), host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return refused("did not take the request: " + err.Error())
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 0x05 {
		return refused("did not answer the request")
	}
	if err := socksReplyError(head[1], address); err != nil {
		return err
	}

	// read and discard the bound address
	var n int
	switch head[3] {
	case 0x01:
		n = 4
	case 0x04:
		n = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return refused("sent a short reply")
		}
		n = int(l[0])
	default:
		return refused("sent an unknown address type")
	}
	if _, err := io.ReadFull(conn, make([]byte, n+2)); err != nil {
		return refused("sent a short reply")
	}
	return nil
}

// socksReplyError returns the error for a SOCKS5 reply code. A refusal by the
// destination itself is the target's answer; every other failure is the
// route's.
func socksReplyError(code byte, address string) error {
	why := map[byte]string{
		0x01: "general failure",
		0x02: "not allowed by the proxy's rules (a Tor exit policy, for one)",
		0x03: "network unreachable",
		0x04: "host unreachable",
		0x06: "timed out",
		0x07: "command not supported",
		0x08: "address type not supported",
	}

	switch code {
	case 0x00:
		return nil
	case 0x05:
		return fmt.Errorf("dial %s: connection refused", address)
	}
	if w, ok := why[code]; ok {
		return fmt.Errorf("%w: the SOCKS proxy could not reach %s: %s", ErrRouteRefused, address, w)
	}
	return fmt.Errorf("%w: the SOCKS proxy could not reach %s: reply %d", ErrRouteRefused, address, code)
}

// httpConnect opens a tunnel to address through the HTTP proxy on conn. A
// greeting the destination sends at once, which the response reader may have
// buffered, is kept for the caller.
func httpConnect(conn net.Conn, address string, user *url.Userinfo) (net.Conn, error) {
	req := "CONNECT " + address + " HTTP/1.1\r\nHost: " + address + "\r\n"
	if user != nil {
		pass, _ := user.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(user.Username() + ":" + pass))
		req += "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		return nil, fmt.Errorf("%w: the HTTP proxy did not take the request: %v", ErrRouteRefused, err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("%w: the HTTP proxy did not answer: %v", ErrRouteRefused, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: the HTTP proxy could not reach %s: %s", ErrRouteRefused, address, resp.Status)
	}

	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// bufferedConn reads first what the proxy's response reader buffered.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}
