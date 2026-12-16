// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import et "github.com/owasp-amass/amass/v5/engine/types"

// NewBinaryEdge returns an inert plugin for compatibility with existing Go callers.
//
// Deprecated: Coalition discontinued the standalone BinaryEdge service on March 31,
// 2025. Remove calls to this constructor. The plugin registers no handlers and
// makes no API requests. See:
// https://help.coalitioninc.com/?article=binaryedge-transition-faq-34383910057371
func NewBinaryEdge() et.Plugin {
	return &binaryEdge{}
}

type binaryEdge struct{}

func (*binaryEdge) Name() string { return "BinaryEdge" }

func (*binaryEdge) Start(r et.Registry) error {
	r.Log().Warn("BinaryEdge has been discontinued; remove NewBinaryEdge from your plugin list")
	return nil
}

func (*binaryEdge) Stop() {}
