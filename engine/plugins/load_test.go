// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package plugins

import (
	"strings"
	"testing"
)

func TestBinaryEdgeNotLoaded(t *testing.T) {
	for _, newPlugin := range pluginNewFuncs {
		if p := newPlugin(); p != nil && strings.EqualFold(p.Name(), "BinaryEdge") {
			t.Fatal("BinaryEdge must not be loaded by default")
		}
	}
}
