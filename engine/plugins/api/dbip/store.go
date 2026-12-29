// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dbip

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/internal/mmdb"
)

// downloadURL is where DB-IP publishes a month's IP to City Lite database.
const downloadURL = "https://download.db-ip.com/free/dbip-city-lite-%s.mmdb.gz"

// prefix and suffix name the database files kept, one per month.
const (
	prefix = "dbip-city-lite-"
	suffix = ".mmdb"
)

// maxDatabase bounds a downloaded database once uncompressed; a month's is
// about 130 MB.
const maxDatabase = 1 << 30

// retryAfter is how long a failed download, or a month not published yet,
// waits before it is tried again.
const retryAfter = 6 * time.Hour

// store keeps the newest database in the output directory and replaces it
// when a new month's is published.
type store struct {
	dir string
	now func() time.Time
	log *slog.Logger

	mu    sync.Mutex
	r     *mmdb.Reader
	month string    // the month r was published for, as YYYY-MM
	tried time.Time // when a newer database was last asked for
	// retired are the databases r replaced, still open for the lookups
	// that were reading them
	retired []*mmdb.Reader
	// fetching holds one download at a time
	fetching chan struct{}
}

func newStore() *store {
	return &store{now: time.Now, fetching: make(chan struct{}, 1),
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func monthOf(t time.Time) string { return t.UTC().Format("2006-01") }

// reader returns the database to look addresses up in, or nil when there is
// none yet and none could be downloaded. The first call downloads the
// current month's database, waiting for it; a call once a new month has
// begun starts its download and answers with the database it has.
func (s *store) reader(ctx context.Context, client *http.Client) *mmdb.Reader {
	s.mu.Lock()
	r, month, tried := s.r, s.month, s.tried
	s.mu.Unlock()

	now := s.now()
	if r != nil {
		if month != monthOf(now) && now.Sub(tried) >= retryAfter {
			go func() {
				defer support.Guard(nil, "DB-IP: refreshing the database")
				s.refresh(client)
			}()
		}
		return r
	}

	select {
	case s.fetching <- struct{}{}:
		defer func() { <-s.fetching }()
	case <-ctx.Done():
		return nil
	}

	s.mu.Lock()
	r, tried = s.r, s.tried
	s.mu.Unlock()
	if r != nil {
		return r
	}
	if r = s.openNewest(); r != nil {
		return r
	}
	if !tried.IsZero() && now.Sub(tried) < retryAfter {
		return nil
	}
	return s.download(ctx, client)
}

// refresh downloads a newer month's database, unless a download is under way.
func (s *store) refresh(client *http.Client) {
	select {
	case s.fetching <- struct{}{}:
		defer func() { <-s.fetching }()
	default:
		return
	}
	s.mu.Lock()
	tried := s.tried
	s.mu.Unlock()
	if s.now().Sub(tried) < retryAfter {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	_ = s.download(ctx, client)
}

// openNewest opens the newest database kept from an earlier run, and asks for
// a newer one when a new month has begun.
func (s *store) openNewest() *mmdb.Reader {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil
	}
	var months []string
	for _, e := range entries {
		if name := e.Name(); strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
			months = append(months, strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(months)))
	for _, m := range months {
		r, err := mmdb.Open(s.path(m))
		if err != nil {
			continue
		}
		s.use(r, m)
		return r
	}
	return nil
}

func (s *store) path(month string) string { return filepath.Join(s.dir, prefix+month+suffix) }

// download fetches the current month's database, or the last month's when the
// current one is not published yet, and returns it, or the database kept
// before when neither could be fetched.
func (s *store) download(ctx context.Context, client *http.Client) *mmdb.Reader {
	now := s.now()
	s.mu.Lock()
	s.tried = now
	have := s.month
	s.mu.Unlock()

	for _, month := range []string{monthOf(now), monthOf(now.AddDate(0, -1, 0))} {
		if month <= have {
			break
		}
		err := s.fetch(ctx, client, month)
		if errors.Is(err, errNotPublished) {
			continue
		}
		if err != nil {
			s.log.Info("the DB-IP database could not be downloaded", "month", month, "error", err)
			break
		}
		r, err := mmdb.Open(s.path(month))
		if err != nil {
			break
		}
		s.log.Info("IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0: database downloaded", "month", month)
		s.use(r, month)
		s.prune(month)
		return r
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.r
}

// errNotPublished says a month's database is not published (yet).
var errNotPublished = errors.New("not published")

// fetch downloads and uncompresses a month's database to its file, checking
// that it is a city database before keeping it.
func (s *store) fetch(ctx context.Context, client *http.Client, month string) error {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(downloadURL, month), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return errNotPublished
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %s", resp.Status)
	}

	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, prefix+month+"-*.tmp")
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmp.Name())
		}
	}()

	n, err := io.Copy(tmp, io.LimitReader(zr, maxDatabase+1))
	if err != nil {
		return err
	}
	if n > maxDatabase {
		return errors.New("the database is larger than expected")
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	r, err := mmdb.Open(tmp.Name())
	if err != nil {
		return err
	}
	kind := r.Metadata.DatabaseType
	_ = r.Close()
	if !strings.Contains(strings.ToLower(kind), "city") {
		return fmt.Errorf("the database is a %q database, not a city database", kind)
	}
	if err := os.Rename(tmp.Name(), s.path(month)); err != nil {
		return err
	}
	keep = true
	return nil
}

// use makes r the database looked in. The one it replaces is closed a minute
// later, once the lookups under way have read it, or when the store closes.
func (s *store) use(r *mmdb.Reader, month string) {
	s.mu.Lock()
	old := s.r
	s.r, s.month = r, month
	if old != nil {
		s.retired = append(s.retired, old)
	}
	s.mu.Unlock()
	if old != nil {
		time.AfterFunc(time.Minute, func() { s.retire(old) })
	}
}

// retire closes a replaced database, unless the store closed it already.
func (s *store) retire(old *mmdb.Reader) {
	s.mu.Lock()
	found := false
	for i, r := range s.retired {
		if r == old {
			s.retired = append(s.retired[:i], s.retired[i+1:]...)
			found = true
			break
		}
	}
	s.mu.Unlock()
	if found {
		_ = old.Close()
	}
}

// prune removes the databases of months before keep; a file still open is
// left for a later run to remove.
func (s *store) prune(keep string) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) && name != prefix+keep+suffix {
			_ = os.Remove(filepath.Join(s.dir, name))
		}
	}
}

// close closes the database and those it replaced.
func (s *store) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.r != nil {
		_ = s.r.Close()
		s.r, s.month = nil, ""
	}
	for _, r := range s.retired {
		_ = r.Close()
	}
	s.retired = nil
}
