// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/owasp-amass/amass/v6/config"
)

// healthPath is the one route every client may ask: it says only that the
// engine is up, and clients wait on it before they have anything to send.
const healthPath = "/api/v1/health"

// access decides which clients the API answers. The API starts and stops
// collection from the engine's address, so it answers only this host unless
// the engine was given credentials (config.EngineCredentials), and then
// answers only requests that carry them (HTTP Basic), from any host. The
// credentials are a password in every request, so a client on another host
// is answered over HTTPS only (config.EngineTLSFiles), unless the engine
// was told the network is private (config.EnginePlainHTTPAllowed).
type access struct {
	required   bool
	user, pass [sha256.Size]byte
	// encrypted says the API serves HTTPS, and plain that it may take
	// credentials over plain HTTP from another host.
	encrypted, plain bool
	// names are the host names a client on this host may address the engine
	// by, besides localhost and the loopback addresses.
	names map[string]bool
}

func newAccess() access {
	a := access{names: map[string]bool{}}
	if user, pass, ok := config.EngineCredentials(); ok {
		a.required, a.user, a.pass = true, sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass))
	}
	_, _, a.encrypted, _ = config.EngineTLSFiles()
	a.plain = config.EnginePlainHTTPAllowed()
	if h, err := os.Hostname(); err == nil && h != "" {
		a.names[strings.ToLower(h)] = true
	}
	if h := os.Getenv("AMASS_ENGINE_HOST"); h != "" {
		a.names[strings.ToLower(h)] = true
	}
	return a
}

// local reports whether the API answers clients on this host only.
func (a access) local() bool { return !a.required || (!a.encrypted && !a.plain) }

// address is what the API listens on: the loopback address when it answers
// this host only, so that no other host finds the port open, and every
// address when it answers others.
func (a access) address() string {
	if a.local() {
		return "127.0.0.1:4000"
	}
	return ":4000"
}

// mode describes whom the API answers, for the log.
func (a access) mode() string {
	switch {
	case !a.required:
		return "clients on this host only (set AMASS_ENGINE_USER and AMASS_ENGINE_PASSWORD to answer others)"
	case a.encrypted:
		return "clients with the engine's credentials, from any host, over HTTPS"
	case a.plain:
		return "clients with the engine's credentials, from any host, over plain HTTP (AMASS_ENGINE_ALLOW_HTTP)"
	}
	return "clients with the engine's credentials, on this host only: set AMASS_ENGINE_TLS_CERT and " +
		"AMASS_ENGINE_TLS_KEY to answer other hosts over HTTPS"
}

// middleware refuses the requests the API does not answer:
//   - without credentials on the engine, a client that is not on this host,
//     or that addresses the engine by a name that is not this host's (a
//     page in a local browser reaching the engine through a name an
//     attacker points at loopback);
//   - with credentials, a request that does not carry them, and one from
//     another host over plain HTTP, whose password crossed the network in
//     the clear (the client refuses to send it, too);
//   - a request a web page sent from another origin, which carries Origin;
//   - a body that is not declared as JSON, which a web page can send to
//     another origin without asking.
func (a access) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == healthPath {
			next.ServeHTTP(w, r)
			return
		}

		switch {
		case a.required && a.local() && !loopbackAddr(r.RemoteAddr):
			writeError(w, http.StatusForbidden, "plain HTTP from another host is refused",
				errors.New("give the engine a certificate (AMASS_ENGINE_TLS_CERT and AMASS_ENGINE_TLS_KEY), "+
					"or set AMASS_ENGINE_ALLOW_HTTP=true where the network between the hosts is private"))
			return
		case a.required:
			if user, pass, ok := r.BasicAuth(); !ok || !a.matches(user, pass) {
				w.Header().Set("WWW-Authenticate", `Basic realm="Amass Engine", charset="UTF-8"`)
				writeError(w, http.StatusUnauthorized, "credentials required",
					errors.New("send the engine's AMASS_ENGINE_USER and AMASS_ENGINE_PASSWORD"))
				return
			}
		case !loopbackAddr(r.RemoteAddr):
			writeError(w, http.StatusForbidden, "clients on other hosts are refused",
				errors.New("set AMASS_ENGINE_USER and AMASS_ENGINE_PASSWORD on the engine and on its clients"))
			return
		case !a.localName(r.Host):
			writeError(w, http.StatusForbidden, "unexpected host name", nil)
			return
		}

		if origin := r.Header.Get("Origin"); origin != "" && !sameOrigin(origin, r.Host) {
			writeError(w, http.StatusForbidden, "requests from another origin are refused", nil)
			return
		}
		if r.ContentLength != 0 {
			if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil ||
				mt != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "the body must be application/json", nil)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// matches compares the credentials in constant time, whatever their lengths.
func (a access) matches(user, pass string) bool {
	u, p := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass))
	return subtle.ConstantTimeCompare(u[:], a.user[:])&subtle.ConstantTimeCompare(p[:], a.pass[:]) == 1
}

// localName reports whether a request's Host names this host: localhost, a
// loopback address, the host's own name or the name the engine's clients are
// told to use.
func (a access) localName(hostport string) bool {
	host := hostOnly(hostport)
	if host == "localhost" || a.names[host] {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// loopbackAddr reports whether a connection's remote address is this host's
// loopback.
func loopbackAddr(remote string) bool {
	addr, err := netip.ParseAddr(hostOnly(remote))
	return err == nil && addr.Unmap().IsLoopback()
}

// sameOrigin reports whether an Origin header names the host the request
// was sent to.
func sameOrigin(origin, hostport string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, hostport)
}

// hostOnly returns the host of a host:port in lower case, without the
// brackets or zone of an IPv6 address.
func hostOnly(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return strings.ToLower(host)
}
