// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package documents

import (
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
)

func TestReadsPerSession(t *testing.T) {
	a := plugintest.NewSession(t)
	b := plugintest.NewSession(t)
	two := 2
	b.Config().DocumentReads = &two

	if got := cap(slotsFor(a)); got != config.DefaultDocumentReads {
		t.Errorf("a session without the option reads %d at once, want %d", got, config.DefaultDocumentReads)
	}
	if got := cap(slotsFor(b)); got != 2 {
		t.Errorf("a session with document_reads 2 reads %d at once", got)
	}

	// b's two slots are taken; a third read waits until the session ends
	var releases []func()
	for range 2 {
		release, ok := acquireRead(b)
		if !ok {
			t.Fatal("a free slot was not given")
		}
		releases = append(releases, release)
	}
	if _, ok := acquireRead(a); !ok {
		t.Error("one session's full slots held up another session")
	}

	done := make(chan bool)
	go func() {
		_, ok := acquireRead(b)
		done <- ok
	}()
	b.Kill()
	if ok := <-done; ok {
		t.Error("a read was given a slot after its session ended")
	}

	for _, release := range releases {
		release()
	}
	if got := len(slotsFor(b)); got != 0 {
		t.Errorf("%d slots are still held after every read gave its slot back", got)
	}
}
