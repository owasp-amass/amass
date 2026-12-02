// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
)

// webFilePort is the port of a host's default HTTPS origin, the only origin
// whose well-known and crawler files the web-file probes read.
const webFilePort = 443

// ServiceAddress returns the address, protocol and port a Service's ID names
// (ServiceWithIdentifier: "<address>:<protocol>:<port>-<hash>").
func ServiceAddress(serv *oamplat.Service) (string, string, int, bool) {
	if serv == nil {
		return "", "", 0, false
	}
	id := serv.ID
	if i := strings.LastIndex(id, "-"); i > 0 {
		id = id[:i]
	}
	rest, portStr, ok := cutLast(id, ":")
	if !ok {
		return "", "", 0, false
	}
	addr, proto, ok := cutLast(rest, ":")
	port, err := strconv.Atoi(portStr)
	if !ok || err != nil || addr == "" || port <= 0 {
		return "", "", 0, false
	}
	return addr, proto, port, true
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// WebHostToProbe returns the host name whose default HTTPS origin a
// web-file probe may read, for a Service event: in active mode only, a web
// service on port 443 of a host name (not an address) that is in scope or
// admitted, which plugin (with source src) has not checked within the TTL
// from Service to toType. It marks the Service checked. It returns "" for any
// other event.
func WebHostToProbe(e *et.Event, toType oam.AssetType, src *et.Source, plugin string) (string, error) {
	host, err := WebHostToCheck(e, toType, src, plugin)
	if err != nil || host == "" {
		return host, err
	}
	MarkAssetMonitored(e.Session, e.Entity, src)
	return host, nil
}

// WebHostToCheck is WebHostToProbe without the mark, for a plugin that marks
// the Service checked (MarkAssetMonitored) only once the host answered, so a
// host that could not be reached is tried again before the TTL ends.
func WebHostToCheck(e *et.Event, toType oam.AssetType, src *et.Source, plugin string) (string, error) {
	host := WebHost(e)
	if host == "" {
		return "", nil
	}

	since, err := TTLStartTime(e.Session.Config(), string(oam.Service), string(toType), plugin)
	if err != nil {
		return "", err
	}
	if AssetMonitoredWithinTTL(e.Session, e.Entity, src, since) {
		return "", nil
	}
	return host, nil
}

// WebHost returns the host name of a Service event whose default HTTPS
// origin an active probe may read: in active mode only, a web service on port
// 443 of a host name (not an address) that is in scope or admitted. It
// returns "" for any other event, and checks no TTL: a plugin that keeps the
// TTL of each URL it reads, not of the Service, starts here.
func WebHost(e *et.Event) string {
	serv, ok := e.Entity.Asset.(*oamplat.Service)
	if !ok || !e.Session.Config().Active {
		return ""
	}
	addr, proto, port, ok := ServiceAddress(serv)
	if !ok || proto != "tcp" || port != webFilePort || net.ParseIP(addr) != nil {
		return ""
	}
	host := strings.ToLower(addr)
	if !HostInScope(e, host) {
		return ""
	}
	return host
}

// HostInScope reports whether a host name is in the session's scope or was
// admitted to it, the hosts the active probes may reach.
func HostInScope(e *et.Event, host string) bool {
	st := e.Session.Scope().Standing(&oamdns.FQDN{Name: host})
	return st == et.InScope || st == et.StandingAdmitted
}

// ProbeBody GETs a URL on a target host with the session's probe client, paced
// like the other active probes to that host, and returns the body of a 200
// answer. maxBytes, when positive, rejects a larger body without reading
// past it; otherwise the HTTP package's own limit applies.
func ProbeBody(e *et.Event, host, u string, maxBytes int) ([]byte, error) {
	if err := PaceProbe(e, host); err != nil {
		return nil, err
	}
	e.Session.NetSem().Acquire()
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), amassnet.ActiveTimeout(e.Session.Ctx(), 15*time.Second))
	defer cancel()

	start := time.Now()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().Probe,
		&amasshttp.Request{URL: u, MaxBytes: int64(maxBytes)})
	e.Session.NetSem().Release()
	// a body past the limit is an answer, not a failed probe
	var tooLarge error
	if errors.Is(err, amasshttp.ErrBodyTooLarge) {
		tooLarge, err = err, nil
	}
	RecordProbe(e, host, err, time.Since(start))
	if err != nil {
		return nil, err
	}
	if tooLarge != nil {
		return nil, fmt.Errorf("%s: %v: %w", amasshttp.Scrub(u), tooLarge, ErrProbeAnswered)
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: unexpected answer: %w", amasshttp.Scrub(u), ErrProbeAnswered)
	}
	return []byte(resp.Body), nil
}

// ErrProbeAnswered is wrapped in a ProbeBody error when the host answered,
// but not with the file (a status other than 200, or an answer too large).
var ErrProbeAnswered = errors.New("the host answered")

// Answered reports whether a ProbeBody call got an answer from the host,
// the file or not.
func Answered(err error) bool { return err == nil || errors.Is(err, ErrProbeAnswered) }

// WebCheck marks a web Service checked (MarkAssetMonitored) when Done is
// called, but only once a probe of its host answered (Saw), so a host that
// could not be reached is checked again before the TTL ends. It pairs with
// WebHostToCheck.
type WebCheck struct {
	e        *et.Event
	src      *et.Source
	answered bool
}

// NewWebCheck returns the check of the Service of e by src.
func NewWebCheck(e *et.Event, src *et.Source) *WebCheck { return &WebCheck{e: e, src: src} }

// Saw records a ProbeBody result.
func (c *WebCheck) Saw(err error) {
	if Answered(err) {
		c.answered = true
	}
}

// Done marks the Service checked when a probe answered.
func (c *WebCheck) Done() {
	if c.answered {
		MarkAssetMonitored(c.e.Session, c.e.Entity, c.src)
	}
}

// StoreHostFile records the URL of a file read from a host, linked to the
// host's FQDN (URL --domain--> FQDN), with src as their source. It returns
// the URL's entity, or nil when it was not stored.
func StoreHostFile(ctx context.Context, sess et.Session, raw, host string, src *et.Source) *dbt.Entity {
	u := RawURLToOAM(raw)
	if u == nil {
		return nil
	}
	ent, err := sess.DB().CreateAsset(ctx, u)
	if err != nil || ent == nil {
		return nil
	}
	AddSource(ctx, sess, ent, src)
	LinkAsset(ctx, sess, ent, "domain", &oamdns.FQDN{Name: host}, src)
	return ent
}
