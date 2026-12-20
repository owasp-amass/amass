// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package screenshot reads the images a browser took of crawled pages from
// the folder the crawler that took them writes to (options.crowler.images).
// A page is marked with the name of its image (semantics.ScreenshotProperty);
// the engine checks an image is there before it marks a page, and the
// Explorer's server reads one to show it. Nothing here writes to the folder.
package screenshot

import (
	"errors"
	"io"
	"os"
	"time"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// MaxSize is the largest file taken for a screenshot.
const MaxSize = 64 << 20

// signature is how a PNG file begins.
const signature = "\x89PNG\r\n\x1a\n"

// ErrNone is returned when the folder holds no screenshot of the name.
var ErrNone = errors.New("no screenshot")

// Open opens the screenshot name in the folder dir, at its start: a regular
// file of a screenshot's name (semantics.ScreenshotFile) that begins as a
// PNG does and is no larger than MaxSize. The file is opened within the
// folder, so a link that leads out of it is not followed. ErrNone when no
// folder is named or it holds no such file.
func Open(dir, name string) (*os.File, os.FileInfo, error) {
	if dir == "" || !semantics.ScreenshotFile(name) {
		return nil, nil, ErrNone
	}
	f, err := os.OpenInRoot(dir, name)
	if err != nil {
		return nil, nil, ErrNone
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Size() > MaxSize) {
		err = ErrNone
	}
	if err == nil {
		head := make([]byte, len(signature))
		if _, rerr := io.ReadFull(f, head); rerr != nil || string(head) != signature {
			err = ErrNone
		} else if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			err = ErrNone
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, ErrNone
	}
	return f, info, nil
}

// Taken returns when the screenshot name in the folder dir was written,
// and whether the folder holds it (Open).
func Taken(dir, name string) (time.Time, bool) {
	f, info, err := Open(dir, name)
	if err != nil {
		return time.Time{}, false
	}
	_ = f.Close()
	return info.ModTime(), true
}
