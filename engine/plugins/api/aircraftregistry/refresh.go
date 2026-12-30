// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package aircraftregistry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/afmt"
)

// current returns the kept aircraft, read again when the kept file changed, and
// whether they are within the refresh time. The caller holds p.mu.
func (p *registry) current() (index, bool, error) {
	path := filepath.Join(p.dir, keptFile)
	fi, err := os.Stat(path)
	if err != nil {
		return nil, false, err
	}
	if p.kept == nil || fi.ModTime().UnixNano() != p.loadedAt {
		kept, err := readKept(path)
		if err != nil {
			// made anew
			_ = os.Remove(path)
			return nil, false, fmt.Errorf("%s: %w", keptFile, err)
		}
		p.kept, p.loadedAt = kept, fi.ModTime().UnixNano()
	}
	return p.kept, p.now().Sub(fi.ModTime()) < time.Duration(loadRules().RefreshDays)*24*time.Hour, nil
}

// start begins a download of the registry, on a context of its own, so it does
// not end with the session that happened to ask first. The caller holds p.mu
// and joins it.
func (p *registry) start(e *et.Event, logged slog.Attr) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(e.Session.Ctx()), downloadTimeout)
	run := &refreshRun{cancel: cancel, done: make(chan struct{})}
	p.running = run

	// a session that did not wait for it is not over before it is
	e.Session.Stats().AddBackground(1)
	go func() {
		defer support.Guard(e.Session, "aircraft registry: refreshing the register")
		defer e.Session.Stats().DoneBackground(1)
		defer cancel()

		err := p.refresh(ctx, e, logged)
		if err != nil {
			e.Session.Log().Debug("aircraft registry not refreshed", "error", err.Error(), logged)
		}

		p.mu.Lock()
		defer p.mu.Unlock()
		p.running, p.failure, p.failedAt = nil, err, p.now()
		// what the end of a session broke off says nothing of the FAA's
		// server: whoever still waits starts it again
		if errors.Is(ctx.Err(), context.Canceled) || e.Session.Done() {
			p.failure = nil
		}
		for _, stop := range run.leave {
			stop()
		}
		run.err = err
		close(run.done)
	}()
}

// join has the download under way serve the session too: it is given up when
// every session it serves has ended. The caller holds p.mu.
func (p *registry) join(sess et.Session) {
	run := p.running
	run.asking++
	run.leave = append(run.leave, context.AfterFunc(sess.Ctx(), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if run.asking--; run.asking == 0 {
			run.cancel()
		}
	}))
}

// refresh downloads the registry, writes the companies' business aircraft in
// it to the kept file, and drops the download, which names private owners.
func (p *registry) refresh(ctx context.Context, e *et.Event, logged slog.Attr) error {
	// what an earlier version kept, and a download that a killed run could
	// not remove: both hold names
	for _, pattern := range []string{oldFiles, rawPattern} {
		old, _ := filepath.Glob(filepath.Join(p.dir, pattern))
		for _, name := range old {
			_ = os.Remove(name)
		}
	}
	raw, err := os.CreateTemp(p.dir, rawPattern)
	if err != nil {
		return err
	}
	// an open file can be read without its name, so not even a run that is
	// killed leaves it behind; where the system refuses that, it is removed
	// once closed
	_ = os.Remove(raw.Name())
	defer func() {
		_ = raw.Close()
		_ = os.Remove(raw.Name())
	}()

	size, err := download(ctx, e, raw)
	if err != nil {
		return err
	}
	kept, rows, err := readRegistry(raw, size, p.now())
	if err != nil {
		return err
	}
	if err := writeKept(filepath.Join(p.dir, keptFile), kept); err != nil {
		return err
	}
	e.Session.Log().Info("aircraft registry read", "registrations", rows, "kept", len(kept), logged)
	return nil
}

// agent names the collector to the FAA, whose server refuses the name Go's
// HTTP client gives itself, and any name with a web address in it. That is
// why support.CachedDownload, which sends the former, is not used here.
var agent = "OWASP-Amass/" + strings.TrimPrefix(afmt.Version, "v")

// download writes the FAA's download to f, through the session's client, and
// returns its size.
func download(ctx context.Context, e *et.Event, f io.Writer) (int64, error) {
	r := loadRules()
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.DataURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", agent)
	resp, err := support.BulkClient(e).Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s: status %s", r.DataURL, resp.Status)
	}

	n, err := io.Copy(f, io.LimitReader(resp.Body, r.MaxBytes+1))
	if err != nil {
		return 0, err
	}
	if n > r.MaxBytes {
		return 0, fmt.Errorf("%s: over the %d byte limit", r.DataURL, r.MaxBytes)
	}
	if n == 0 {
		return 0, errors.New("the aircraft registry's download is empty")
	}
	return n, nil
}
