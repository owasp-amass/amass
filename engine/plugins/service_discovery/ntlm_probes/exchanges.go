// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ntlm_probes

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// Each exchange starts an NTLM login with no name and no password on a
// connection it is given, reads the CHALLENGE the server answers with, and
// then cancels the login and leaves: the login is never finished, and
// nothing a server keeps is changed.

var (
	// errNoNTLM reports a server that does not offer NTLM.
	errNoNTLM = errors.New("the server does not offer NTLM")
	// errUnexpected reports an answer the exchange does not expect.
	errUnexpected = errors.New("unexpected answer")
)

// maxAnswer bounds what is read of one answer.
const maxAnswer = 64 << 10

// startTLS wraps conn in TLS. The certificate is not checked: the exchange
// reads what the server says, it does not trust it.
func startTLS(ctx context.Context, conn net.Conn) (net.Conn, error) {
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tc, nil
}

// text is a line-oriented protocol connection.
type text struct {
	conn net.Conn
	r    *bufio.Reader
}

func newText(conn net.Conn) *text {
	return &text{conn: conn, r: bufio.NewReader(io.LimitReader(conn, maxAnswer))}
}

func (t *text) send(line string) error {
	_, err := io.WriteString(t.conn, line+"\r\n")
	return err
}

func (t *text) line() (string, error) {
	l, err := t.r.ReadString('\n')
	if err != nil && l == "" {
		return "", err
	}
	return strings.TrimRight(l, "\r\n"), nil
}

// smtpReply reads an SMTP reply, all its lines, and returns its code.
func (t *text) smtpReply() (int, []string, error) {
	var lines []string
	for {
		l, err := t.line()
		if err != nil {
			return 0, lines, err
		}
		if len(l) < 3 {
			return 0, lines, errUnexpected
		}
		lines = append(lines, l)
		if len(l) == 3 || l[3] != '-' {
			var code int
			_, err := fmt.Sscanf(l[:3], "%d", &code)
			return code, lines, err
		}
	}
}

// offersNTLM reports whether capability lines name NTLM as a mechanism of
// the line that starts with keyword (SMTP's AUTH, POP3's SASL), or as
// IMAP's AUTH=NTLM.
func offersNTLM(lines []string, keyword string) bool {
	for _, l := range lines {
		u := strings.ToUpper(l)
		if strings.Contains(u, "AUTH=NTLM") {
			return true
		}
		fields := strings.FieldsFunc(u, func(r rune) bool { return r == ' ' || r == '-' || r == '=' })
		if len(fields) > 1 && (fields[0] == keyword || (len(fields) > 2 && fields[1] == keyword)) {
			for _, f := range fields {
				if f == "NTLM" {
					return true
				}
			}
		}
	}
	return false
}

// offers reports whether a capability line names keyword.
func offers(lines []string, keyword string) bool {
	for _, l := range lines {
		for _, f := range strings.FieldsFunc(strings.ToUpper(l), func(r rune) bool { return r == ' ' || r == '-' }) {
			if f == keyword {
				return true
			}
		}
	}
	return false
}

// decodeToken reads the base64 token that follows a prefix such as "334 "
// or "+ ".
func decodeToken(line, prefix string) ([]byte, error) {
	if !strings.HasPrefix(line, prefix) {
		return nil, errUnexpected
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
}

// smtpChallenge asks an SMTP server (RFC 4954), after STARTTLS when it
// offers NTLM only behind it.
func smtpChallenge(ctx context.Context, conn net.Conn, implicitTLS bool) ([]byte, error) {
	t := newText(conn)
	if code, _, err := t.smtpReply(); err != nil || code != 220 {
		return nil, errUnexpected
	}
	ehlo := func() ([]string, error) {
		if err := t.send("EHLO amass"); err != nil {
			return nil, err
		}
		code, lines, err := t.smtpReply()
		if err != nil || code != 250 {
			return nil, errUnexpected
		}
		return lines, nil
	}
	lines, err := ehlo()
	if err != nil {
		return nil, err
	}
	if !implicitTLS && !offersNTLM(lines, "AUTH") && offers(lines, "STARTTLS") {
		if err := t.send("STARTTLS"); err != nil {
			return nil, err
		}
		if code, _, err := t.smtpReply(); err != nil || code != 220 {
			return nil, errUnexpected
		}
		tc, err := startTLS(ctx, conn)
		if err != nil {
			return nil, err
		}
		t = newText(tc)
		if lines, err = ehlo(); err != nil {
			return nil, err
		}
	}
	if !offersNTLM(lines, "AUTH") {
		return nil, errNoNTLM
	}

	if err := t.send("AUTH NTLM " + base64.StdEncoding.EncodeToString(negotiateMessage())); err != nil {
		return nil, err
	}
	code, reply, err := t.smtpReply()
	if err != nil || code != 334 || len(reply) == 0 {
		return nil, errUnexpected
	}
	challenge, err := decodeToken(reply[0], "334 ")
	// the login is cancelled (RFC 4954 4) and the session ended
	_ = t.send("*")
	_, _, _ = t.smtpReply()
	_ = t.send("QUIT")
	return challenge, err
}

// imapChallenge asks an IMAP server (RFC 9051 6.2.2), after STARTTLS when
// it offers NTLM only behind it.
func imapChallenge(ctx context.Context, conn net.Conn, implicitTLS bool) ([]byte, error) {
	t := newText(conn)
	if l, err := t.line(); err != nil || !strings.HasPrefix(l, "* OK") {
		return nil, errUnexpected
	}
	// command sends a tagged command and returns its lines up to the
	// tagged reply
	n := 0
	command := func(cmd string) ([]string, error) {
		n++
		tag := fmt.Sprintf("a%d", n)
		if err := t.send(tag + " " + cmd); err != nil {
			return nil, err
		}
		var lines []string
		for {
			l, err := t.line()
			if err != nil {
				return lines, err
			}
			lines = append(lines, l)
			if strings.HasPrefix(l, tag+" ") {
				if !strings.HasPrefix(l, tag+" OK") {
					return lines, errUnexpected
				}
				return lines, nil
			}
		}
	}
	caps, err := command("CAPABILITY")
	if err != nil {
		return nil, err
	}
	if !implicitTLS && !offersNTLM(caps, "AUTH") && offers(caps, "STARTTLS") {
		if _, err := command("STARTTLS"); err != nil {
			return nil, err
		}
		tc, err := startTLS(ctx, conn)
		if err != nil {
			return nil, err
		}
		t = newText(tc)
		if caps, err = command("CAPABILITY"); err != nil {
			return nil, err
		}
	}
	if !offersNTLM(caps, "AUTH") {
		return nil, errNoNTLM
	}

	n++
	tag := fmt.Sprintf("a%d", n)
	if err := t.send(tag + " AUTHENTICATE NTLM"); err != nil {
		return nil, err
	}
	if l, err := t.line(); err != nil || !strings.HasPrefix(l, "+") {
		return nil, errUnexpected
	}
	if err := t.send(base64.StdEncoding.EncodeToString(negotiateMessage())); err != nil {
		return nil, err
	}
	l, err := t.line()
	if err != nil {
		return nil, err
	}
	challenge, err := decodeToken(l, "+ ")
	// the login is cancelled (RFC 9051 6.2.2) and the session ended
	_ = t.send("*")
	_, _ = t.line()
	_ = t.send(fmt.Sprintf("a%d LOGOUT", n+1))
	return challenge, err
}

// pop3Challenge asks a POP3 server (RFC 5034), after STLS when it offers
// NTLM only behind it.
func pop3Challenge(ctx context.Context, conn net.Conn, implicitTLS bool) ([]byte, error) {
	t := newText(conn)
	if l, err := t.line(); err != nil || !strings.HasPrefix(l, "+OK") {
		return nil, errUnexpected
	}
	capa := func() ([]string, error) {
		if err := t.send("CAPA"); err != nil {
			return nil, err
		}
		if l, err := t.line(); err != nil || !strings.HasPrefix(l, "+OK") {
			return nil, errUnexpected
		}
		var lines []string
		for {
			l, err := t.line()
			if err != nil {
				return lines, err
			}
			if l == "." {
				return lines, nil
			}
			lines = append(lines, l)
		}
	}
	caps, err := capa()
	if err != nil {
		return nil, err
	}
	if !implicitTLS && !offersNTLM(caps, "SASL") && offers(caps, "STLS") {
		if err := t.send("STLS"); err != nil {
			return nil, err
		}
		if l, err := t.line(); err != nil || !strings.HasPrefix(l, "+OK") {
			return nil, errUnexpected
		}
		tc, err := startTLS(ctx, conn)
		if err != nil {
			return nil, err
		}
		t = newText(tc)
		if caps, err = capa(); err != nil {
			return nil, err
		}
	}
	if !offersNTLM(caps, "SASL") {
		return nil, errNoNTLM
	}

	if err := t.send("AUTH NTLM"); err != nil {
		return nil, err
	}
	if l, err := t.line(); err != nil || !strings.HasPrefix(l, "+") {
		return nil, errUnexpected
	}
	if err := t.send(base64.StdEncoding.EncodeToString(negotiateMessage())); err != nil {
		return nil, err
	}
	l, err := t.line()
	if err != nil {
		return nil, err
	}
	challenge, err := decodeToken(l, "+ ")
	// the login is cancelled (RFC 5034 4) and the session ended
	_ = t.send("*")
	_, _ = t.line()
	_ = t.send("QUIT")
	return challenge, err
}

// httpChallenge asks a web server that offers scheme (NTLM or Negotiate)
// in its WWW-Authenticate header (RFC 4559).
func httpChallenge(ctx context.Context, client *http.Client, url, scheme string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", scheme+" "+base64.StdEncoding.EncodeToString(negotiateMessage()))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAnswer))

	for _, v := range resp.Header.Values("WWW-Authenticate") {
		if token, err := decodeToken(v, scheme+" "); err == nil && findChallenge(token) != nil {
			return token, nil
		}
	}
	return nil, errNoNTLM
}

// authScheme is the scheme a web server's stored headers offer NTLM by:
// NTLM itself, or Negotiate, which takes an NTLM message too; "" for none.
func authScheme(headers map[string][]string) string {
	var offered []string
	for k, vals := range headers {
		if strings.EqualFold(k, "WWW-Authenticate") {
			offered = append(offered, vals...)
		}
	}
	scheme := ""
	for _, v := range offered {
		fields := strings.Fields(v)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(strings.TrimRight(fields[0], ",")) {
		case "ntlm":
			return "NTLM"
		case "negotiate":
			scheme = "Negotiate"
		}
	}
	return scheme
}
