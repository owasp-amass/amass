// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
)

// A lookup that finds no row means the entity is not stored; any other
// error, such as an unreachable database, does not.
func TestMissingEntity(t *testing.T) {
	for err, want := range map[error]bool{
		sql.ErrNoRows:                        true,
		fmt.Errorf("get: %w", sql.ErrNoRows): true,
		errors.New("tx queryrow callback: no rows in result set"): true,
		errors.New("connection refused"):                          false,
		nil:                                                       false,
	} {
		if got := MissingEntity(err); got != want {
			t.Errorf("MissingEntity(%v) = %v, want %v", err, got, want)
		}
	}
}
