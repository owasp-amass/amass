// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	"github.com/owasp-amass/amass/v5/internal/net/dns"
	"github.com/owasp-amass/amass/v5/internal/net/pacer"
)

const (
	// Accept is the default HTTP Accept header value used by Amass.
	Accept = "text/html,application/json,application/xhtml+xml,application/xml;q=0.5,*/*;q=0.2"
	// AcceptLang is the default HTTP Accept-Language header value used by Amass.
	AcceptLang       = "en-US,en;q=0.5"
	defaultUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
	windowsUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
	darwinUserAgent  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
)

var (
	// UserAgent is the default user agent used by Amass during HTTP requests.
	UserAgent   string
	subRE       = dns.AnySubdomainRegex()
	nameStripRE = regexp.MustCompile(`^(u[0-9a-f]{4}|20|22|25|27|2b|2f|3d|3a|40)`)
)

// DefaultClient is the same HTTP client used by the package methods.
var DefaultClient *http.Client

// SourceClient is DefaultClient paced per data source host (internal/net/pacer):
// for collectors that query third-party sources outside a session's clients.
// Requests to the stack's own services (the engine API, libpostal) use
// DefaultClient, which is not paced.
var SourceClient *http.Client

// Header represents the HTTP headers for requests and responses.
type Header map[string][]string

// Request represents the HTTP request in the Amass preferred format.
type Request struct {
	URL    string
	Method string
	Header Header
	Body   string
	Auth   *BasicAuth
	// MaxBytes is the most of the response body to read; zero means
	// DefaultMaxBody. A longer body fails the request with ErrBodyTooLarge,
	// unless Truncate is set: then its first MaxBytes are kept and the
	// response is marked Truncated.
	MaxBytes int64
	Truncate bool
}

// Response represents the HTTP response in the Amass preferred format.
type Response struct {
	Status     string
	StatusCode int
	Proto      string
	ProtoMajor int
	ProtoMinor int
	Header     Header
	Body       string
	Length     int64
	TLS        *tls.ConnectionState
	// Truncated reports that the body was longer than the request's limit
	// and only its start was kept (Request.Truncate).
	Truncated bool
}

// DefaultMaxBody is the most of a response body RequestWebPage reads for a
// request that sets no limit of its own. Whoever answers a request decides
// how much it sends, so every read is bounded.
const DefaultMaxBody = 64 << 20

// ErrBodyTooLarge is the error for a response body longer than the request's
// limit.
var ErrBodyTooLarge = errors.New("the response body is larger than the limit")

// BasicAuth contains the data used for HTTP basic authentication.
type BasicAuth struct {
	Username string
	Password string
}

func init() {
	DefaultClient = &http.Client{
		Timeout: 3 * time.Minute,
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			MaxResponseHeaderBytes: amassnet.MaxResponseHeaders,
			DialContext:            amassnet.NewDialContext(15 * time.Second),
			MaxIdleConns:           200,
			MaxIdleConnsPerHost:    20,
			IdleConnTimeout:        90 * time.Second,
			TLSHandshakeTimeout:    8 * time.Second,
			ExpectContinueTimeout:  0,
			ResponseHeaderTimeout:  15 * time.Second,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			DisableCompression:     false,
		},
		Jar: nil,
	}
	// paced; its time limit starts once its wait for the source's turn is
	// over (pacer.TransportWithin), so waiting never uses it up
	SourceClient = &http.Client{
		Transport: pacer.Default.TransportWithin(DefaultClient.Transport, DefaultClient.Timeout),
	}

	switch runtime.GOOS {
	case "windows":
		UserAgent = windowsUserAgent
	case "darwin":
		UserAgent = darwinUserAgent
	default:
		UserAgent = defaultUserAgent
	}
}

// HdrToAmassHeader converts a net/http Header to an Amass Header.
func HdrToAmassHeader(hdr http.Header) Header {
	h := make(Header)
	for k, v := range hdr {
		if len(v) > 0 {
			h[k] = append(h[k], v...)
		}
	}
	return h
}

// response reads resp into the Amass format, taking at most limit bytes of
// its body (DefaultMaxBody when limit is not positive), and closes the body.
// A longer body is ErrBodyTooLarge, unless truncate is set: then its first
// limit bytes are kept and the response is marked Truncated. The limit
// counts the body as delivered, after any decompression. A body that could
// not be read to its end is not kept.
func response(resp *http.Response, limit int64, truncate bool) (*Response, error) {
	if limit <= 0 {
		limit = DefaultMaxBody
	}

	out := &Response{
		Status:     resp.Status,
		StatusCode: resp.StatusCode,
		Proto:      resp.Proto,
		ProtoMajor: resp.ProtoMajor,
		ProtoMinor: resp.ProtoMinor,
		Header:     HdrToAmassHeader(resp.Header),
		TLS:        resp.TLS,
	}
	if resp.Body == nil {
		return out, nil
	}
	defer func() { _ = resp.Body.Close() }()

	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case int64(len(b)) > limit && !truncate:
		return nil, fmt.Errorf("%w of %d bytes", ErrBodyTooLarge, limit)
	case int64(len(b)) > limit:
		b, out.Truncated = b[:limit], true
	case err != nil:
		b = nil
	}
	out.Body, out.Length = string(b), int64(len(b))
	return out, nil
}

// RequestWebPage returns the response headers, body, and status code for the provided URL when successful.
func RequestWebPage(ctx context.Context, client *http.Client, r *Request) (*Response, error) {
	if r == nil {
		return nil, errors.New("failed to provide a valid Amass HTTP request")
	}

	if r.Method == "" {
		r.Method = http.MethodGet
	} else if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodDelete {
		return nil, errors.New("failed to provide a valid HTTP method")
	}

	req, err := http.NewRequestWithContext(ctx, r.Method, r.URL, strings.NewReader(r.Body))
	if err != nil {
		return nil, err
	}
	req.Close = true

	if r.Auth != nil && r.Auth.Username != "" && r.Auth.Password != "" {
		req.SetBasicAuth(r.Auth.Username, r.Auth.Password)
	}

	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", Accept)
	req.Header.Set("Accept-Language", AcceptLang)
	for k, values := range r.Header {
		for _, v := range values {
			req.Header.Set(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		// the error quotes the URL, which may carry a data source's key
		return nil, scrubError(err)
	}
	return response(resp, r.MaxBytes, r.Truncate)
}

// TLSConn attempts to make a TLS connection with the host on the given port.
func TLSConn(ctx context.Context, host string, port int) (*tls.Conn, error) {
	// set the maximum time allowed for making the connection
	tCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// obtain the connection
	dial := amassnet.NewPublicDialContext(5 * time.Second)
	conn, err := dial(tCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}

	c := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	// attempt to acquire the certificate chain
	if err := c.HandshakeContext(tCtx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// CleanName will clean up the names scraped from the web.
func CleanName(name string) string {
	clean, err := strconv.Unquote("\"" + strings.TrimSpace(name) + "\"")
	if err != nil {
		return name
	}

	if re := subRE.FindString(clean); re != "" {
		clean = re
	}

	clean = strings.ToLower(clean)
	for {
		clean = strings.Trim(clean, "-.")

		i := nameStripRE.FindStringIndex(clean)
		if i == nil {
			break
		}
		clean = clean[i[1]:]
	}
	return clean
}
