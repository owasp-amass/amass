// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"time"
)

// NamesUnder is what the graph holds under a domain: the domain itself and
// the host names below it, those first stored since a time, and the newest.
type NamesUnder struct {
	Total  int64        `json:"total"`
	New    int64        `json:"new"`
	Newest []StoredName `json:"newest,omitempty"`
}

// StoredName is a host name and when it was first stored.
type StoredName struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	StoredAt time.Time `json:"stored_at"`
}

// NameReader is implemented by graphs that can sum up the names under a
// domain in one read. It returns ErrUnsupported when the store cannot.
type NameReader interface {
	NamesUnder(ctx context.Context, domain string, since time.Time, newest int) (NamesUnder, error)
}
