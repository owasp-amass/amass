// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package amass_engine

import (
	"net"
	"net/http"
	"net/http/pprof"
	"time"
)

// profilerAddr is where the engine serves Go's profiler when asked to.
const profilerAddr = "127.0.0.1:6060"

// profiler returns the handler of Go's profiler. It is served only when the
// engine is started with -pprof, and only to a client that addresses it as
// this host: a page in a local browser can reach a loopback port through a
// name that someone points there, and a profile shows the engine's command
// line and what it is working on.
func profiler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" || r.Header.Get("Origin") != "" {
			http.Error(w, "the profiler answers this host only", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// serveProfiler serves the profiler until the engine ends.
func serveProfiler() {
	srv := &http.Server{Addr: profilerAddr, Handler: profiler(), ReadHeaderTimeout: 5 * time.Second}
	// unguarded: the profiler's own server, whose handlers net/http guards
	go func() { _ = srv.ListenAndServe() }()
}
