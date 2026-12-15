// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// tailBytes is how much of a file's end is asked for first: the footer
	// of a file of places is usually within it.
	tailBytes = 1 << 20
	// maxFooter bounds a file's footer.
	maxFooter = 64 << 20
	// readTimeout bounds one range request.
	readTimeout = 5 * time.Minute
)

// remoteFile reads parts of a file over HTTPS with range requests, so a
// file of several hundred megabytes is read a few column chunks at a time.
// It is what the Parquet reader reads from (io.ReaderAt and io.Seeker).
type remoteFile struct {
	ctx    context.Context
	client *http.Client
	url    string
	size   int64
	off    int64
}

func (f *remoteFile) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 || off >= f.size {
		return 0, io.EOF
	}
	want := int64(len(b))
	if off+want > f.size {
		want = f.size - off
	}
	if want == 0 {
		return 0, nil
	}

	body, _, err := f.get(fmt.Sprintf("bytes=%d-%d", off, off+want-1), want)
	if err != nil {
		return 0, err
	}
	n := copy(b, body)
	if int64(n) < int64(len(b)) {
		return n, io.EOF
	}
	return n, nil
}

func (f *remoteFile) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += f.off
	case io.SeekEnd:
		offset += f.size
	default:
		return 0, errors.New("invalid whence")
	}
	if offset < 0 {
		return 0, errors.New("negative position")
	}
	f.off = offset
	return offset, nil
}

// get asks for a range of the file and returns the bytes and the file's
// size, from the Content-Range the server answers with. limit bounds the
// bytes read.
func (f *remoteFile) get(rng string, limit int64) ([]byte, int64, error) {
	ctx, cancel := context.WithTimeout(f.ctx, readTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Range", rng)
	req.Header.Set("User-Agent", userAgent())

	resp, err := f.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	size := f.size
	switch resp.StatusCode {
	case http.StatusPartialContent:
		if s := contentRangeSize(resp.Header.Get("Content-Range")); s > 0 {
			size = s
		}
	case http.StatusOK:
		// the whole file: only a file no longer than the range is accepted
		if resp.ContentLength < 0 || resp.ContentLength > limit {
			return nil, 0, fmt.Errorf("%s: the server does not answer range requests", f.url)
		}
		size = resp.ContentLength
	default:
		return nil, 0, fmt.Errorf("%s: status %s", f.url, resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(body)) > limit {
		return nil, 0, fmt.Errorf("%s: more bytes than asked for", f.url)
	}
	return body, size, nil
}

// contentRangeSize reads the file's size from "bytes 10-20/12345", or 0.
func contentRangeSize(h string) int64 {
	i := strings.LastIndexByte(h, '/')
	if i < 0 {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(h[i+1:]), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// footer returns the file's Parquet footer (the file metadata, without its
// length and magic number) and the file's size. It reads the end of the
// file once, and the rest of the footer when it is longer.
func (f *remoteFile) footer() ([]byte, int64, error) {
	tail, size, err := f.get("bytes=-"+strconv.Itoa(tailBytes), tailBytes)
	if err != nil {
		return nil, 0, err
	}
	f.size = size
	if size < 12 || int64(len(tail)) < 8 || string(tail[len(tail)-4:]) != "PAR1" {
		return nil, 0, fmt.Errorf("%s: not a Parquet file", f.url)
	}

	n := int64(binary.LittleEndian.Uint32(tail[len(tail)-8 : len(tail)-4]))
	if n <= 0 || n > maxFooter || n+12 > size {
		return nil, 0, fmt.Errorf("%s: a footer of %d bytes cannot be read", f.url, n)
	}
	if n+8 <= int64(len(tail)) {
		start := int64(len(tail)) - 8 - n
		return tail[start : start+n], size, nil
	}

	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, size-8-n); err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}
	return buf, size, nil
}

// footerCache keeps each file's footer on disk, by release, so a file is
// opened again without being asked for its footer. A release's files never
// change; the footers of older releases are removed.
type footerCache struct {
	dir string
}

func (c footerCache) path(release, fileURL string) string {
	return filepath.Join(c.dir, release, strings.TrimSuffix(filepath.Base(fileURL), ".parquet")+".footer")
}

// load returns a footer and the file's size kept for the release, or nil.
func (c footerCache) load(release, fileURL string) ([]byte, int64) {
	b, err := os.ReadFile(c.path(release, fileURL))
	if err != nil || len(b) < 9 {
		return nil, 0
	}
	size := int64(binary.LittleEndian.Uint64(b[:8]))
	if size <= 0 {
		return nil, 0
	}
	return b[8:], size
}

// store keeps a footer and the file's size, and removes the footers of
// other releases.
func (c footerCache) store(release, fileURL string, footer []byte, size int64) {
	dst := c.path(release, fileURL)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return
	}
	if entries, err := os.ReadDir(c.dir); err == nil {
		for _, ent := range entries {
			if ent.IsDir() && ent.Name() != release {
				_ = os.RemoveAll(filepath.Join(c.dir, ent.Name()))
			}
		}
	}

	b := make([]byte, 8, 8+len(footer))
	binary.LittleEndian.PutUint64(b, uint64(size))
	b = append(b, footer...)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, dst)
}
