// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package mcprelay connects an MCP client that only starts local commands
// (stdio) to the Amass MCP HTTP server. It forwards each JSON-RPC message
// the client writes as a Streamable HTTP request, with the server's bearer
// token, and writes the server's replies back, one message per line. The
// client then gets the HTTP server itself: the same tools, the drawing
// links it serves, and the one run journal.
package mcprelay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	sessionHeader  = "Mcp-Session-Id"
	versionHeader  = "MCP-Protocol-Version"
	maxErrorDetail = 300
	// endTimeout bounds the request that ends the server's session.
	endTimeout = 5 * time.Second
)

// Relay forwards one stdio client's session to an MCP HTTP endpoint.
type Relay struct {
	Endpoint string
	Token    string
	Client   *http.Client

	outMu sync.Mutex
	out   io.Writer

	mu      sync.Mutex
	session string
	version string
	// init and initialized are the client's initialize request and its
	// initialized notification, sent again to open a new session when the
	// server no longer knows the old one (it restarted).
	init, initialized []byte
	// reopen lets one request at a time open the new session.
	reopen sync.Mutex
}

// envelope is what the relay reads of a message: whether it is a request
// (an id and a method), and which.
type envelope struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
}

// Run relays the messages read from in until it ends, writing the replies to
// out, then ends the server's session.
func (r *Relay) Run(ctx context.Context, in io.Reader, out io.Writer) error {
	if r.Endpoint == "" {
		return errors.New("no MCP endpoint to relay to")
	}
	if r.Client == nil {
		r.Client = http.DefaultClient
	}
	r.out = out

	var wg sync.WaitGroup
	reader := bufio.NewReaderSize(in, 1<<16)
	for {
		line, err := reader.ReadBytes('\n')
		if msg := bytes.TrimSpace(line); len(msg) > 0 {
			var env envelope
			if jerr := json.Unmarshal(msg, &env); jerr != nil {
				r.writeError(nil, fmt.Sprintf("relay: the message is not JSON: %v", jerr))
			} else if isRequest(env) && env.Method != "initialize" {
				// a request may take long (a tool call): its reply is
				// written when it comes, and later messages go on
				wg.Add(1)
				// unguarded: the relay is one assistant's own process; a
				// panic ends it, which the assistant sees and starts again
				go func(m []byte, e envelope) {
					defer wg.Done()
					r.forward(ctx, m, e)
				}(bytes.Clone(msg), env)
			} else {
				// initialize gives the session the later messages carry;
				// notifications and replies keep their order
				r.remember(msg, env)
				r.forward(ctx, msg, env)
			}
		}
		if err != nil {
			wg.Wait()
			r.endSession()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func isRequest(e envelope) bool {
	return e.Method != "" && len(e.ID) > 0 && string(e.ID) != "null"
}

// remember keeps the client's initialize request and initialized
// notification, to open a new session with them later.
func (r *Relay) remember(msg []byte, env envelope) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch env.Method {
	case "initialize":
		r.init = bytes.Clone(msg)
	case "notifications/initialized":
		r.initialized = bytes.Clone(msg)
	}
}

// post sends one message with the session's headers.
func (r *Relay) post(ctx context.Context, msg []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Endpoint, bytes.NewReader(msg))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	r.setHeaders(req)
	return r.Client.Do(req)
}

// sessionGone reports whether the server answered that it does not know the
// session the request carried: it restarted, or ended the session.
func sessionGone(resp *http.Response, sent string) bool {
	return resp.StatusCode == http.StatusNotFound && sent != ""
}

// reopenSession opens a new session with the client's own initialize request
// and initialized notification, unless another request has already opened
// one since stale was sent. The client is not told: to it the session
// carries on.
func (r *Relay) reopenSession(ctx context.Context, stale string) bool {
	r.reopen.Lock()
	defer r.reopen.Unlock()

	r.mu.Lock()
	if r.session != stale {
		r.mu.Unlock()
		return true
	}
	init, initialized := r.init, r.initialized
	r.session = ""
	r.mu.Unlock()
	if init == nil {
		return false
	}

	resp, err := r.post(ctx, init)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	id := resp.Header.Get(sessionHeader)
	if resp.StatusCode >= 300 || id == "" {
		return false
	}
	r.mu.Lock()
	r.session = id
	r.mu.Unlock()

	if initialized != nil {
		if resp, err := r.post(ctx, initialized); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}
	return true
}

// forward sends one message and writes what the server answers. A message
// the server refuses because it no longer knows the session (it restarted)
// is sent once more in a new session.
func (r *Relay) forward(ctx context.Context, msg []byte, env envelope) {
	r.mu.Lock()
	sent := r.session
	r.mu.Unlock()

	resp, err := r.post(ctx, msg)
	if err != nil {
		r.failed(env, fmt.Sprintf("relay: the MCP server did not answer: %v", err))
		return
	}
	if env.Method != "initialize" && sessionGone(resp, sent) {
		_ = resp.Body.Close()
		if !r.reopenSession(ctx, sent) {
			r.failed(env, "relay: the MCP server no longer knows this session, and a new one could not be opened")
			return
		}
		if resp, err = r.post(ctx, msg); err != nil {
			r.failed(env, fmt.Sprintf("relay: the MCP server did not answer: %v", err))
			return
		}
	}
	defer func() { _ = resp.Body.Close() }()

	if id := resp.Header.Get(sessionHeader); id != "" {
		r.mu.Lock()
		if r.session == "" {
			r.session = id
		}
		r.mu.Unlock()
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorDetail))
		r.failed(env, fmt.Sprintf("relay: the MCP server answered %s: %s", resp.Status,
			strings.TrimSpace(string(body))))
		return
	}
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return
	}

	ctype, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch ctype {
	case "text/event-stream":
		r.readEvents(resp.Body)
	default:
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			r.failed(env, fmt.Sprintf("relay: reading the reply: %v", err))
			return
		}
		if len(bytes.TrimSpace(body)) > 0 {
			r.write(body)
		}
	}
}

// readEvents writes the data of each server-sent event, a JSON-RPC message.
func (r *Relay) readEvents(body io.Reader) {
	reader := bufio.NewReaderSize(body, 1<<16)
	var data []byte
	for {
		line, err := reader.ReadBytes('\n')
		text := bytes.TrimRight(line, "\r\n")
		switch {
		case len(text) == 0 && len(line) > 0:
			// a blank line ends the event
			if len(data) > 0 {
				r.write(data)
				data = nil
			}
		case bytes.HasPrefix(text, []byte("data:")):
			if len(data) > 0 {
				data = append(data, '\n')
			}
			data = append(data, bytes.TrimPrefix(bytes.TrimPrefix(text, []byte("data:")), []byte(" "))...)
		}
		if err != nil {
			if len(data) > 0 {
				r.write(data)
			}
			return
		}
	}
}

func (r *Relay) setHeaders(req *http.Request) {
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.session != "" {
		req.Header.Set(sessionHeader, r.session)
	}
	if r.version != "" {
		req.Header.Set(versionHeader, r.version)
	}
}

// write writes a message on one line, and notes the protocol version an
// initialize reply agrees.
func (r *Relay) write(msg []byte) {
	var line bytes.Buffer
	if err := json.Compact(&line, msg); err != nil {
		return
	}

	var reply struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	if json.Unmarshal(line.Bytes(), &reply) == nil && reply.Result.ProtocolVersion != "" {
		r.mu.Lock()
		if r.version == "" {
			r.version = reply.Result.ProtocolVersion
		}
		r.mu.Unlock()
	}

	line.WriteByte('\n')
	r.outMu.Lock()
	defer r.outMu.Unlock()
	_, _ = r.out.Write(line.Bytes())
}

// failed answers a request the server could not; a notification or reply
// that fails has no one to tell but the log.
func (r *Relay) failed(env envelope, message string) {
	if isRequest(env) {
		r.writeError(env.ID, message)
	}
}

func (r *Relay) writeError(id json.RawMessage, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	msg, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": -32603, "message": message}})
	if err == nil {
		r.write(msg)
	}
}

// endSession tells the server the client is gone.
func (r *Relay) endSession() {
	r.mu.Lock()
	session := r.session
	r.mu.Unlock()
	if session == "" {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), endTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, r.Endpoint, nil)
	if err != nil {
		return
	}
	r.setHeaders(req)
	if resp, err := r.Client.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}
