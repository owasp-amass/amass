// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"log"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
	et "github.com/owasp-amass/amass/v6/engine/types"
)

// upgrader keeps the package's default origin check: a request that carries
// an Origin (a web page's) is refused unless the Origin is the engine's own
// host. The engine's clients are programs, which send none.
var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
}

// WSLogsHandler godoc
//
// @Summary      Stream session logs (WebSocket)
// @Description  Upgrades the HTTP connection to a WebSocket and streams session log lines as UTF-8 text frames.
// @Description  The server sends periodic ping frames (~30s) and expects pong responses; idle connections may be closed.
// @Tags         sessions
// @Param        session_token  path  string  true  "Session token (UUID)"
// @Success      101  "Switching Protocols (WebSocket upgrade)"
// @Failure      400  {object}  ErrorResponse  "Invalid session token"
// @Failure      404  {object}  ErrorResponse  "Session not found"
// @Router       /sessions/{session_token}/ws/logs [get]
// @Header  	 101  {string}  Upgrade     "websocket"
// @Header  	 101  {string}  Connection  "Upgrade"
func (v *V1Handlers) WSLogsHandler(w http.ResponseWriter, r *http.Request) {
	sess, ok := v.session(w, r)
	if !ok {
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("ws upgrade failed: %v", err)
		return
	}

	conn.SetReadLimit(1 << 20)
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	ps := sess.PubSub()
	ch := ps.Subscribe()
	go func() {
		defer et.Guard(nil, "the log stream of a client")
		defer func() { _ = conn.Close() }()
		defer ps.Unsubscribe(ch)

		writeLoop(conn, ch, readLoop(conn))
	}()
	v.log.Info("connected to session log stream")
}

// readLoop reads from the client, which handles its pong and close frames,
// and returns a channel closed once the client is gone or stops answering.
func readLoop(conn *websocket.Conn) <-chan struct{} {
	gone := make(chan struct{})

	go func() {
		defer et.Guard(nil, "reading a client's side of a log stream")
		defer close(gone)

		for {
			if _, _, err := conn.NextReader(); err != nil {
				return
			}
		}
	}()
	return gone
}

// writeLoop sends the client the log lines until the session ends or the
// client is gone.
func writeLoop(conn *websocket.Conn, ch <-chan *string, gone <-chan struct{}) {
	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()

	for {
		select {
		case <-gone:
			return
		case msg, ok := <-ch:
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				_ = conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(*msg)); err != nil {
				return
			}
		case <-ping.C:
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
